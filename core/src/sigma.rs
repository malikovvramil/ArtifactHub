//! Sigma rules of a folder (the examiner's, else those in tools\sigma\rules) run over the case's
//! parsed event logs. Nothing is downloaded. Rules are data: they are only read and matched.
//!
//! A rule that can not be judged is never passed off as one that found nothing: it is listed with
//! the reason, whether that is something in the rule, a log the case does not have, or a field the
//! events do not record.
use crate::case::Case;
use crate::ingest::columns;
use crate::{stop, toolmgr};
use anyhow::{bail, Context as _, Result};
use duckdb::params;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value as Yaml};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const TABLE: &str = "sigma_hits";
const EVENTS: &str = "evtxecmd_evtx";
/// The summary of the last run, kept in `info`.
const SUMMARY: &str = "sigma_summary";

const MAX_RULE_FILE: u64 = 1 << 20;
const MAX_RULE_FILES: usize = 20_000;
/// Parentheses and "not"s inside one another.
const MAX_DEPTH: usize = 100;
const MAX_HITS_PER_RULE: usize = 10_000;
const MAX_HITS: usize = 200_000;
const MAX_DETAILS: usize = 600;
const CHUNK: i64 = 5_000;

/// Something to tell the examiner about one rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub file: String,
    pub title: String,
    pub reason: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub folder: String,
    /// Rules found in the folder: `tested` + `skipped` + `idle`.
    pub rules: usize,
    /// Rules that had events to look at.
    pub tested: usize,
    /// Rules with at least one hit.
    pub matched: usize,
    pub hits: usize,
    /// Events in the case's event logs.
    pub events: usize,
    /// Not run at all.
    pub skipped: Vec<Note>,
    /// Run, but not every event could be judged, or not every hit was kept.
    pub partial: Vec<Note>,
    /// The case has no events of the log these look in.
    pub idle: Vec<Note>,
}

// ---------------------------------------------------------------- where a rule looks

/// Channels and event ids (both lower case; empty means any) a rule's log source covers.
#[derive(Debug, Clone)]
struct Scope {
    channels: Vec<String>,
    ids: Vec<&'static str>,
}

impl Scope {
    fn covers(&self, channel: &str, id: &str) -> bool {
        (self.channels.is_empty() || self.channels.iter().any(|c| c == channel)) && (self.ids.is_empty() || self.ids.contains(&id))
    }
}

const SYSMON: &str = "microsoft-windows-sysmon/operational";
const POWERSHELL: [&str; 2] = ["microsoft-windows-powershell/operational", "powershellcore/operational"];
const CLASSIC: &str = "windows powershell";

fn service_channels(service: &str) -> Option<&'static [&'static str]> {
    Some(match service {
        "security" => &["security"],
        "system" => &["system"],
        "application" => &["application"],
        "sysmon" => &[SYSMON],
        "powershell" => &POWERSHELL,
        "powershell-classic" => &[CLASSIC],
        "taskscheduler" => &["microsoft-windows-taskscheduler/operational"],
        "wmi" => &["microsoft-windows-wmi-activity/operational"],
        "windefend" => &["microsoft-windows-windows defender/operational"],
        "firewall-as" => &["microsoft-windows-windows firewall with advanced security/firewall"],
        "bits-client" => &["microsoft-windows-bits-client/operational"],
        "codeintegrity-operational" => &["microsoft-windows-codeintegrity/operational"],
        "dns-server" => &["dns server"],
        "dns-server-analytic" => &["microsoft-windows-dns-server/analytical"],
        "dns-server-audit" => &["microsoft-windows-dns-server/audit"],
        "dns-client" => &["microsoft-windows-dns client events/operational"],
        "driver-framework" => &["microsoft-windows-driverframeworks-usermode/operational"],
        "ntlm" => &["microsoft-windows-ntlm/operational"],
        "applocker" => &[
            "microsoft-windows-applocker/msi and script",
            "microsoft-windows-applocker/exe and dll",
            "microsoft-windows-applocker/packaged app-deployment",
            "microsoft-windows-applocker/packaged app-execution",
        ],
        "printservice-admin" => &["microsoft-windows-printservice/admin"],
        "printservice-operational" => &["microsoft-windows-printservice/operational"],
        "terminalservices-localsessionmanager" => &["microsoft-windows-terminalservices-localsessionmanager/operational"],
        "smbclient-security" => &["microsoft-windows-smbclient/security"],
        "smbclient-connectivity" => &["microsoft-windows-smbclient/connectivity"],
        "smbserver-connectivity" => &["microsoft-windows-smbserver/connectivity"],
        "msexchange-management" => &["msexchange management"],
        "shell-core" => &["microsoft-windows-shell-core/operational"],
        "openssh" => &["openssh/operational"],
        "security-mitigations" => &[
            "microsoft-windows-security-mitigations/kernel mode",
            "microsoft-windows-security-mitigations/user mode",
        ],
        "diagnosis-scripted" => &["microsoft-windows-diagnosis-scripted/operational"],
        "appxdeployment-server" => &["microsoft-windows-appxdeploymentserver/operational"],
        "appxpackaging-om" => &["microsoft-windows-appxpackaging/operational"],
        "appmodel-runtime" => &["microsoft-windows-appmodel-runtime/admin"],
        "lsa-server" => &["microsoft-windows-lsa/operational"],
        "capi2" => &["microsoft-windows-capi2/operational"],
        "certificateservicesclient-lifecycle-system" => &["microsoft-windows-certificateservicesclient-lifecycle-system/operational"],
        "vhdmp" => &["microsoft-windows-vhdmp/operational"],
        "ldap_debug" => &["microsoft-windows-ldap-client/debug"],
        "sense" => &["microsoft-windows-sense/operational"],
        _ => return None,
    })
}

fn category_sources(category: &str) -> Option<Vec<(&'static str, &'static [&'static str])>> {
    let sysmon = |ids: &'static [&'static str]| vec![(SYSMON, ids)];
    let powershell = |ids: &'static [&'static str]| POWERSHELL.iter().map(|&c| (c, ids)).collect();
    Some(match category {
        "process_creation" => vec![(SYSMON, &["1"][..]), ("security", &["4688"][..])],
        "file_change" => sysmon(&["2"]),
        "network_connection" => sysmon(&["3"]),
        "sysmon_status" => sysmon(&["4", "16"]),
        "process_termination" => sysmon(&["5"]),
        "driver_load" => sysmon(&["6"]),
        "image_load" => sysmon(&["7"]),
        "create_remote_thread" => sysmon(&["8"]),
        "raw_access_thread" | "raw_access_read" => sysmon(&["9"]),
        "process_access" => sysmon(&["10"]),
        "file_event" => sysmon(&["11"]),
        "registry_add" | "registry_delete" => sysmon(&["12"]),
        "registry_set" => sysmon(&["13"]),
        "registry_rename" => sysmon(&["14"]),
        "registry_event" => sysmon(&["12", "13", "14"]),
        "create_stream_hash" => sysmon(&["15"]),
        "pipe_created" => sysmon(&["17", "18"]),
        "wmi_event" => sysmon(&["19", "20", "21"]),
        "dns_query" => sysmon(&["22"]),
        "file_delete" => sysmon(&["23", "26"]),
        "clipboard_change" => sysmon(&["24"]),
        "process_tampering" => sysmon(&["25"]),
        "file_delete_detected" => sysmon(&["26"]),
        "file_block_executable" => sysmon(&["27"]),
        "file_block_shredding" => sysmon(&["28"]),
        "file_executable_detected" => sysmon(&["29"]),
        "sysmon_error" => sysmon(&["255"]),
        "ps_module" => powershell(&["4103"]),
        "ps_script" => powershell(&["4104"]),
        "ps_classic_start" => vec![(CLASSIC, &["400"][..])],
        "ps_classic_provider_start" => vec![(CLASSIC, &["600"][..])],
        "ps_classic_script" => vec![(CLASSIC, &["800"][..])],
        _ => return None,
    })
}

// ---------------------------------------------------------------- what a rule asks

#[derive(Debug)]
enum Matcher {
    Equals(String),
    Starts(String),
    Ends(String),
    Contains(String),
    /// Wildcards, windash and "re".
    Pattern(Regex),
    Network(IpAddr, u8),
    Number(fn(f64, f64) -> bool, f64),
    Null,
}

impl Matcher {
    /// `value` is already lower case unless the test is case-sensitive.
    fn matches(&self, value: &str) -> bool {
        match self {
            Matcher::Equals(want) => value == want,
            Matcher::Starts(want) => value.starts_with(want.as_str()),
            Matcher::Ends(want) => value.ends_with(want.as_str()),
            Matcher::Contains(want) => value.contains(want.as_str()),
            Matcher::Pattern(pattern) => pattern.is_match(value),
            Matcher::Network(net, bits) => value.trim().parse().is_ok_and(|ip| within(ip, *net, *bits)),
            Matcher::Number(holds, limit) => number(value).is_some_and(|n| holds(n, *limit)),
            Matcher::Null => value.is_empty(),
        }
    }
}

fn number(text: &str) -> Option<f64> {
    let text = text.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok().map(|n| n as f64),
        None => text.parse().ok(),
    }
}

fn within(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    // "::ffff:10.0.0.1" is the IPv4 address.
    let ip = ip.to_canonical();
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => bits == 0 || (u32::from(a) ^ u32::from(b)) >> (32 - u32::from(bits.min(32))) == 0,
        (IpAddr::V6(a), IpAddr::V6(b)) => bits == 0 || (u128::from(a) ^ u128::from(b)) >> (128 - u32::from(bits.min(128))) == 0,
        _ => false,
    }
}

#[derive(Debug)]
struct Test {
    /// The field, lower case, and as written; None for a keyword, looked for in every value.
    field: Option<(String, String)>,
    cased: bool,
    matcher: Matcher,
}

#[derive(Debug)]
enum Node {
    All(Vec<Node>),
    Any(Vec<Node>),
    Not(Box<Node>),
    /// One of the rule's named searches.
    Search(usize),
    Test(Test),
    Exists(String, String, bool),
}

#[derive(Debug)]
struct Rule {
    file: String,
    title: String,
    id: String,
    level: String,
    /// Where it looks, for messages: "service security".
    source: String,
    scopes: Vec<Scope>,
    /// Field names as Sysmon writes them also have to be found in Security 4688.
    process_creation: bool,
    searches: Vec<Node>,
    condition: Node,
    /// Fields the rule names, lower case; they lead a hit's details.
    fields: Vec<String>,
}

fn text(value: &Yaml) -> Option<String> {
    match value {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Number(n) => Some(n.to_string()),
        Yaml::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Piece {
    Char(char),
    /// "*"
    Many,
    /// "?"
    One,
    /// A dash that windash lets be written in other ways.
    Dash,
}

/// Sigma's wildcards: a backslash takes the meaning from "*", "?" and another backslash, and is
/// itself everywhere else.
fn pieces(value: &str) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(match c {
            '*' => Piece::Many,
            '?' => Piece::One,
            '\\' => match chars.peek() {
                Some(&next @ ('*' | '?' | '\\')) => {
                    chars.next();
                    Piece::Char(next)
                }
                _ => Piece::Char('\\'),
            },
            c => Piece::Char(c),
        });
    }
    out
}

/// "-x", "/x" and the long dashes mean the same to many Windows programs.
fn windash(pieces: &mut [Piece]) {
    let word = |p: Option<&Piece>| matches!(p, Some(Piece::Char(c)) if c.is_alphanumeric() || *c == '_');
    for at in 0..pieces.len() {
        let dash = matches!(pieces[at], Piece::Char('-' | '/' | '\u{2013}' | '\u{2014}' | '\u{2015}'));
        if dash && (at == 0 || !word(pieces.get(at - 1))) && word(pieces.get(at + 1)) {
            pieces[at] = Piece::Dash;
        }
    }
}

fn pattern(text: &str, flags: &str) -> Result<Regex, String> {
    RegexBuilder::new(text)
        .case_insensitive(flags.contains('i'))
        .multi_line(flags.contains('m'))
        .dot_matches_new_line(flags.contains('s'))
        .size_limit(1 << 20)
        .build()
        .map_err(|e| {
            let last = e.to_string().lines().last().unwrap_or_default().to_string();
            format!("a regular expression is not supported ({last})")
        })
}

/// One value of a "field|modifiers: value" line.
fn matcher(value: &Yaml, mods: &[&str], keyword: bool) -> Result<(Matcher, bool), String> {
    let has = |m: &str| mods.contains(&m);
    for m in mods {
        if !["contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "windash", "cased", "lt", "lte", "gt", "gte"].contains(m) {
            return Err(format!("the modifier \"{m}\" is not supported"));
        }
    }
    let kinds = ["contains", "startswith", "endswith", "re", "cidr", "lt", "lte", "gt", "gte"].iter().filter(|m| has(m)).count();
    let both_ends = kinds == 2 && has("startswith") && has("endswith");
    if (kinds > 1 && !both_ends) || (has("windash") && (has("re") || has("cidr"))) || (!has("re") && (has("i") || has("m") || has("s"))) {
        return Err(format!("the modifiers \"{}\" do not go together", mods.join("|")));
    }
    if value.is_null() {
        if keyword || mods.iter().any(|m| *m != "all") {
            return Err("an empty (null) value has modifiers or no field".into());
        }
        return Ok((Matcher::Null, false));
    }
    let value = text(value).ok_or("a value is a list or a map where text was expected")?;
    if value.contains('%') && has("expand") {
        return Err("placeholders are not supported".into());
    }
    if has("re") {
        let flags: String = ["i", "m", "s"].into_iter().filter(|f| has(f)).collect();
        return Ok((Matcher::Pattern(pattern(&value, &flags)?), true));
    }
    if has("cidr") {
        let (ip, bits) = value.split_once('/').unwrap_or((&value, ""));
        let ip: IpAddr = ip.trim().parse().map_err(|_| format!("\"{value}\" is not a network"))?;
        let most = if ip.is_ipv4() { 32 } else { 128 };
        let bits = if bits.is_empty() { most } else { bits.trim().parse().ok().filter(|b| *b <= most).ok_or_else(|| format!("\"{value}\" is not a network"))? };
        return Ok((Matcher::Network(ip, bits), true));
    }
    let compare: Option<fn(f64, f64) -> bool> = if has("lt") {
        Some(|a, b| a < b)
    } else if has("lte") {
        Some(|a, b| a <= b)
    } else if has("gt") {
        Some(|a, b| a > b)
    } else if has("gte") {
        Some(|a, b| a >= b)
    } else {
        None
    };
    if let Some(holds) = compare {
        let limit = number(&value).ok_or_else(|| format!("\"{value}\" is not a number"))?;
        return Ok((Matcher::Number(holds, limit), false));
    }
    let cased = has("cased");
    let mut wanted = pieces(&if cased { value } else { value.to_lowercase() });
    if has("windash") {
        windash(&mut wanted);
    }
    if (has("contains") || keyword || has("endswith")) && wanted.first() != Some(&Piece::Many) {
        wanted.insert(0, Piece::Many);
    }
    if (has("contains") || keyword || has("startswith")) && wanted.last() != Some(&Piece::Many) {
        wanted.push(Piece::Many);
    }
    // Most values need no regular expression.
    let open = wanted.first() == Some(&Piece::Many);
    let close = wanted.len() > usize::from(open) && wanted.last() == Some(&Piece::Many);
    let middle = &wanted[usize::from(open)..wanted.len() - usize::from(close)];
    if middle.iter().all(|p| matches!(p, Piece::Char(_))) {
        let plain: String = middle.iter().filter_map(|p| if let Piece::Char(c) = p { Some(*c) } else { None }).collect();
        let found = match (open, close) {
            (true, true) => Matcher::Contains(plain),
            (true, false) => Matcher::Ends(plain),
            (false, true) => Matcher::Starts(plain),
            (false, false) => Matcher::Equals(plain),
        };
        return Ok((found, cased));
    }
    let mut built = String::from("^");
    for piece in &wanted {
        match piece {
            Piece::Char(c) => built.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
            Piece::Many => built.push_str(".*"),
            Piece::One => built.push('.'),
            Piece::Dash => built.push_str("[-/\u{2013}\u{2014}\u{2015}]"),
        }
    }
    built.push('$');
    Ok((Matcher::Pattern(pattern(&built, "s")?), cased))
}

/// "field|modifiers: value or list of values"
fn item(key: &str, value: &Yaml, fields: &mut Vec<String>) -> Result<Node, String> {
    let mut parts = key.split('|');
    let name = parts.next().unwrap_or_default();
    let mods: Vec<&str> = parts.collect();
    let keyword = name.is_empty();
    let field = (!keyword).then(|| (name.to_lowercase(), name.to_string()));
    if let Some((lower, _)) = &field {
        if !fields.contains(lower) {
            fields.push(lower.clone());
        }
    }
    if mods.contains(&"exists") {
        let (Some((lower, written)), [_], Some(wanted)) = (field, mods.as_slice(), value.as_bool()) else {
            return Err("\"exists\" takes a field and true or false, with no other modifier".into());
        };
        return Ok(Node::Exists(lower, written, wanted));
    }
    let values: Vec<&Yaml> = match value {
        Yaml::Sequence(list) => list.iter().collect(),
        other => vec![other],
    };
    if values.is_empty() {
        return Err(format!("\"{key}\" has an empty list of values"));
    }
    let mut tests = Vec::new();
    for value in values {
        let (matcher, cased) = matcher(value, &mods, keyword)?;
        tests.push(Node::Test(Test { field: field.clone(), cased, matcher }));
    }
    Ok(if mods.contains(&"all") { Node::All(tests) } else { Node::Any(tests) })
}

fn map(map: &Mapping, fields: &mut Vec<String>) -> Result<Node, String> {
    if map.is_empty() {
        return Err("a search is empty".into());
    }
    let items = map.iter().map(|(key, value)| item(&text(key).ok_or("a field name is not text")?, value, fields));
    Ok(Node::All(items.collect::<Result<_, String>>()?))
}

/// A named search: a map (all must hold), a list of maps or keywords (any), or one keyword.
fn search(value: &Yaml, fields: &mut Vec<String>) -> Result<Node, String> {
    match value {
        Yaml::Mapping(m) => map(m, fields),
        Yaml::Sequence(list) if !list.is_empty() => {
            let parts = list.iter().map(|part| match part {
                Yaml::Mapping(m) => map(m, fields),
                Yaml::Sequence(_) => Err("a list inside a list is not supported".to_string()),
                word => item("", word, fields),
            });
            Ok(Node::Any(parts.collect::<Result<_, _>>()?))
        }
        Yaml::Sequence(_) | Yaml::Null => Err("a search is empty".into()),
        word => item("", word, fields),
    }
}

fn glob(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, rest)) => name.strip_prefix(head).is_some_and(|tail| {
            tail.char_indices().map(|(i, _)| i).chain([tail.len()]).any(|i| glob(rest, &tail[i..]))
        }),
    }
}

/// The condition: names, "and", "or", "not", parentheses, "1 of x*", "all of them".
struct Condition<'a> {
    words: Vec<&'a str>,
    at: usize,
    depth: usize,
    names: &'a [String],
}

impl<'a> Condition<'a> {
    fn parse(text: &'a str, names: &'a [String]) -> Result<Node, String> {
        if text.contains('|') {
            return Err("aggregation (\"| count\" and the like) is not supported".into());
        }
        let mut words = Vec::new();
        for word in text.split_whitespace() {
            let mut rest = word;
            while let Some(at) = rest.find(['(', ')']) {
                words.extend([&rest[..at], &rest[at..=at]].into_iter().filter(|w| !w.is_empty()));
                rest = &rest[at + 1..];
            }
            if !rest.is_empty() {
                words.push(rest);
            }
        }
        let mut parser = Condition { words, at: 0, depth: 0, names };
        let node = parser.any()?;
        match parser.words.get(parser.at) {
            None => Ok(node),
            Some(word) => Err(format!("the condition is not understood at \"{word}\"")),
        }
    }

    fn take(&mut self, word: &str) -> bool {
        let found = self.words.get(self.at).is_some_and(|w| w.eq_ignore_ascii_case(word));
        self.at += usize::from(found);
        found
    }

    fn any(&mut self) -> Result<Node, String> {
        let mut parts = vec![self.all()?];
        while self.take("or") {
            parts.push(self.all()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Node::Any(parts) })
    }

    fn all(&mut self) -> Result<Node, String> {
        let mut parts = vec![self.one()?];
        while self.take("and") {
            parts.push(self.one()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Node::All(parts) })
    }

    fn one(&mut self) -> Result<Node, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("the condition is nested too deeply".into());
        }
        let node = self.atom();
        self.depth -= 1;
        node
    }

    fn atom(&mut self) -> Result<Node, String> {
        if self.take("not") {
            return Ok(Node::Not(Box::new(self.one()?)));
        }
        if self.take("(") {
            let inner = self.any()?;
            if !self.take(")") {
                return Err("a parenthesis is not closed".into());
            }
            return Ok(inner);
        }
        let Some(&word) = self.words.get(self.at) else { return Err("the condition ends too soon".into()) };
        self.at += 1;
        if self.take("of") {
            let every = match word.to_ascii_lowercase().as_str() {
                "1" | "any" => false,
                "all" => true,
                _ => return Err(format!("\"{word} of\" is not supported")),
            };
            let Some(&target) = self.words.get(self.at) else { return Err("the condition ends after \"of\"".into()) };
            self.at += 1;
            let them = target.eq_ignore_ascii_case("them");
            let found: Vec<Node> = self
                .names
                .iter()
                .enumerate()
                // Names starting with "_" are left out of "them".
                .filter(|(_, name)| if them { !name.starts_with('_') } else { glob(target, name) })
                .map(|(i, _)| Node::Search(i))
                .collect();
            if found.is_empty() {
                return Err(format!("no search is called \"{target}\""));
            }
            return Ok(if every { Node::All(found) } else { Node::Any(found) });
        }
        match self.names.iter().position(|name| name == word) {
            Some(i) => Ok(Node::Search(i)),
            None => Err(format!("the condition names \"{word}\", which the detection does not have")),
        }
    }
}

/// Where the rule looks, and a few words for it.
fn log_source(value: Option<&Yaml>) -> Result<(Vec<Scope>, String, bool), String> {
    let part = |name: &str| value.and_then(|v| v.get(name)).and_then(Yaml::as_str).map(str::to_lowercase);
    let (product, category, service) = (part("product"), part("category"), part("service"));
    if let Some(product) = product.as_deref().filter(|p| *p != "windows") {
        return Err(format!("written for {product}, not for Windows event logs"));
    }
    let channels = match service.as_deref() {
        Some(service) => Some(service_channels(service).ok_or_else(|| format!("the log service \"{service}\" is not known"))?),
        None => None,
    };
    let owned = |list: &[&str]| list.iter().map(|c| c.to_string()).collect::<Vec<_>>();
    if let Some(category) = category.as_deref() {
        let sources = category_sources(category).ok_or_else(|| format!("the log category \"{category}\" is not supported"))?;
        let scopes: Vec<Scope> = sources
            .into_iter()
            .filter(|(channel, _)| channels.is_none_or(|list| list.contains(channel)))
            .map(|(channel, ids)| Scope { channels: vec![channel.to_string()], ids: ids.to_vec() })
            .collect();
        if scopes.is_empty() {
            return Err(format!("the log service and the category \"{category}\" have no events in common"));
        }
        return Ok((scopes, format!("{category} events"), category == "process_creation"));
    }
    match (channels, service, product) {
        (Some(list), Some(service), _) => Ok((vec![Scope { channels: owned(list), ids: Vec::new() }], format!("{service} log events"), false)),
        (_, _, Some(_)) => Ok((vec![Scope { channels: Vec::new(), ids: Vec::new() }], "Windows events".into(), false)),
        _ => Err("it names no log source".into()),
    }
}

fn title_of(document: &Yaml, file: &str) -> String {
    document.get("title").and_then(text).unwrap_or_else(|| file.to_string())
}

fn rule(document: &Yaml, file: &str) -> Result<Rule, String> {
    if document.get("correlation").is_some() {
        return Err("correlation rules are not supported".into());
    }
    let detection = document.get("detection").and_then(Yaml::as_mapping).ok_or("there is no detection section")?;
    let (scopes, source, process_creation) = log_source(document.get("logsource"))?;
    let (mut names, mut searches, mut fields) = (Vec::new(), Vec::new(), Vec::new());
    let mut conditions = Vec::new();
    for (key, value) in detection {
        let name = text(key).ok_or("a search name is not text")?;
        match name.as_str() {
            "condition" => match value {
                Yaml::Sequence(list) => {
                    for one in list {
                        conditions.push(one.as_str().ok_or("a condition is not text")?.to_string());
                    }
                }
                one => conditions.push(one.as_str().ok_or("the condition is not text")?.to_string()),
            },
            "timeframe" => return Err("rules with a time frame are not supported".into()),
            _ => {
                searches.push(search(value, &mut fields)?);
                names.push(name);
            }
        }
    }
    if conditions.is_empty() {
        return Err("there is no condition".into());
    }
    let mut parsed = conditions.iter().map(|c| Condition::parse(c, &names)).collect::<Result<Vec<_>, _>>()?;
    let condition = if parsed.len() == 1 { parsed.remove(0) } else { Node::Any(parsed) };
    Ok(Rule {
        file: file.to_string(),
        title: title_of(document, file),
        id: document.get("id").and_then(text).unwrap_or_default(),
        level: document.get("level").and_then(text).unwrap_or_default().to_lowercase(),
        source,
        scopes,
        process_creation,
        searches,
        condition,
        fields,
    })
}

/// Every rule of one file; what can not be used goes to `skipped`.
fn read_rules(content: &str, file: &str, rules: &mut Vec<Rule>, skipped: &mut Vec<Note>) {
    let mut skip = |title: String, reason: String| skipped.push(Note { file: file.to_string(), title, reason });
    let mut documents = Vec::new();
    for part in serde_yaml_ng::Deserializer::from_str(content) {
        match Yaml::deserialize(part) {
            Ok(Yaml::Null) => {}
            Ok(document) => documents.push(document),
            Err(e) => return skip(file.to_string(), format!("not readable as YAML: {e}")),
        }
    }
    if documents.is_empty() {
        return skip(file.to_string(), "the file is empty".into());
    }
    if documents.iter().any(|d| d.get("action").is_some()) {
        return skip(title_of(&documents[0], file), "rule collections (\"action\") are not supported".into());
    }
    for document in &documents {
        match rule(document, file) {
            Ok(rule) => rules.push(rule),
            Err(reason) => skip(title_of(document, file), reason),
        }
    }
}

fn load(folder: &Path, skipped: &mut Vec<Note>) -> Result<Vec<Rule>> {
    if !folder.is_dir() {
        bail!("{} is not a folder", folder.display());
    }
    let mut rules = Vec::new();
    let mut files = 0;
    for entry in walkdir::WalkDir::new(folder).sort_by_file_name() {
        stop::check()?;
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                let file = e.path().map(|p| p.display().to_string()).unwrap_or_default();
                skipped.push(Note { title: file.clone(), file, reason: format!("could not be listed: {e}") });
                continue;
            }
        };
        let yaml = entry.path().extension().is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"));
        if !yaml || !entry.file_type().is_file() {
            continue;
        }
        files += 1;
        if files > MAX_RULE_FILES {
            bail!("more than {MAX_RULE_FILES} rule files: choose a smaller folder");
        }
        let file = entry.path().strip_prefix(folder).unwrap_or(entry.path()).to_string_lossy().replace('\\', "/");
        let content = entry.metadata().map_err(std::io::Error::from).and_then(|m| {
            if m.len() > MAX_RULE_FILE {
                return Err(std::io::Error::other("larger than 1 MB"));
            }
            std::fs::read_to_string(entry.path())
        });
        match content {
            Ok(content) => read_rules(content.trim_start_matches('\u{feff}'), &file, &mut rules, skipped),
            Err(e) => skipped.push(Note { title: file.clone(), file, reason: format!("could not be read: {e}") }),
        }
    }
    if files == 0 {
        bail!("there are no .yml rules in {}", folder.display());
    }
    Ok(rules)
}

// ---------------------------------------------------------------- events

struct Field {
    /// Lower case.
    key: String,
    name: String,
    value: String,
    lower: String,
}

impl Field {
    fn new(name: &str, value: String) -> Field {
        Field { key: name.to_lowercase(), name: name.to_string(), lower: value.to_lowercase(), value }
    }
}

#[derive(Default)]
struct Row {
    time: String,
    id: String,
    level: String,
    provider: String,
    channel: String,
    computer: String,
    user: String,
    record: String,
    description: String,
    payload: String,
}

#[derive(Default)]
struct Event {
    /// What the event itself carries (EventData or UserData).
    data: Vec<Field>,
    /// From the record's header.
    system: Vec<Field>,
    /// Security 4688 under the names process_creation rules use.
    mapped: Vec<Field>,
    created_process: bool,
    /// The payload was there and could not be read.
    unreadable: bool,
}

fn scalar(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Null => Some(String::new()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// Every named value inside, however deep; the innermost name is the field's.
fn leaves(name: &str, value: &serde_json::Value, out: &mut Vec<Field>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, inner) in map {
                leaves(if key == "#text" { name } else { key }, inner, out);
            }
        }
        serde_json::Value::Array(list) => list.iter().for_each(|inner| leaves(name, inner, out)),
        other => {
            if let Some(value) = scalar(other) {
                out.push(Field::new(name, value));
            }
        }
    }
}

/// EvtxECmd's JSON: {"EventData":{"Data":[{"@Name":..,"#text":..}]}}, or "Data" as one value,
/// or {"UserData":{"Something":{field: value}}}.
fn payload(json: &str, out: &mut Vec<Field>) -> bool {
    if json.trim().is_empty() {
        return true;
    }
    let Ok(serde_json::Value::Object(top)) = serde_json::from_str(json) else { return false };
    for (kind, content) in &top {
        let serde_json::Value::Object(content) = content else {
            // "EventData": "" is an event without data.
            if content.as_str().is_some_and(str::is_empty) {
                continue;
            }
            leaves(kind, content, out);
            continue;
        };
        if kind != "EventData" {
            content.values().for_each(|inner| leaves(kind, inner, out));
            continue;
        }
        for (key, value) in content {
            if key != "Data" {
                leaves(key, value, out);
                continue;
            }
            let items = match value {
                serde_json::Value::Array(list) => list.iter().collect(),
                serde_json::Value::Null => Vec::new(),
                one => vec![one],
            };
            let mut unnamed = Vec::new();
            for item in items {
                match item.get("@Name").and_then(|n| n.as_str()) {
                    Some(name) => out.push(Field::new(name, item.get("#text").and_then(scalar).unwrap_or_default())),
                    None => unnamed.extend(item.get("#text").and_then(scalar).or_else(|| scalar(item))),
                }
            }
            if !unnamed.is_empty() {
                out.push(Field::new("Data", unnamed.join(", ")));
            }
        }
    }
    true
}

fn get<'a>(fields: &'a [Field], key: &str) -> Option<&'a Field> {
    fields.iter().find(|f| f.key == key)
}

/// What Sysmon's process creation calls the things a Security 4688 event records.
fn map_4688(data: &[Field]) -> Vec<Field> {
    let mut mapped = Vec::new();
    let real = |key: &str| get(data, key).map(|f| f.value.as_str()).filter(|v| !v.is_empty() && *v != "-");
    let mut add = |name: &str, value: Option<String>| mapped.extend(value.map(|v| Field::new(name, v)));
    // Sysmon writes process ids in decimal.
    let decimal = |key: &str| real(key).map(|v| number(v).map_or(v.to_string(), |n| format!("{n}")));
    add("Image", real("newprocessname").map(String::from));
    add("ParentImage", real("parentprocessname").map(String::from));
    add("ProcessId", decimal("newprocessid"));
    add("ParentProcessId", decimal("processid"));
    // The account the process runs as, where it is not the one that started it.
    let who = if real("targetusername").is_some() { "target" } else { "subject" };
    add("User", real(&format!("{who}username")).map(|name| match real(&format!("{who}domainname")) {
        Some(domain) => format!("{domain}\\{name}"),
        None => name.to_string(),
    }));
    add("LogonId", real(&format!("{who}logonid")).map(String::from));
    add("IntegrityLevel", real("mandatorylabel").and_then(|label| {
        Some(match label {
            "S-1-16-4096" => "Low",
            "S-1-16-8192" | "S-1-16-8448" => "Medium",
            "S-1-16-12288" => "High",
            "S-1-16-16384" => "System",
            _ => return None,
        }
        .to_string())
    }));
    mapped
}

impl Event {
    fn new(row: &Row) -> Event {
        let mut data = Vec::new();
        let unreadable = !payload(&row.payload, &mut data);
        let level = match row.level.as_str() {
            "LogAlways" => "0",
            "Critical" => "1",
            "Error" => "2",
            "Warning" => "3",
            "Info" => "4",
            "Verbose" => "5",
            other => other,
        };
        let mut system = Vec::new();
        for (name, value) in [
            ("EventID", row.id.as_str()),
            ("Channel", row.channel.as_str()),
            ("Provider_Name", row.provider.as_str()),
            ("Computer", row.computer.as_str()),
            ("ComputerName", row.computer.as_str()),
            ("EventRecordID", row.record.as_str()),
            ("UserID", row.user.as_str()),
            ("Level", level),
        ] {
            if !value.is_empty() {
                system.push(Field::new(name, value.to_string()));
            }
        }
        let created_process = row.id == "4688" && row.channel.eq_ignore_ascii_case("security");
        let mapped = if created_process { map_4688(&data) } else { Vec::new() };
        Event { data, system, mapped, created_process, unreadable }
    }

    /// The field's values (none: the event has no such field), or Err when the event can not
    /// say either way.
    fn field(&self, key: &str, process_creation: bool) -> Result<Vec<&Field>, ()> {
        // The header's own, whatever the event's data calls its values.
        if matches!(key, "eventid" | "channel") {
            return Ok(get(&self.system, key).into_iter().collect());
        }
        let translated = process_creation && self.created_process;
        if translated {
            if let Some(found) = get(&self.mapped, key) {
                return Ok(vec![found]);
            }
            // Under these names 4688 means something else, or records it only when set up to.
            if matches!(key, "image" | "parentimage" | "processid" | "parentprocessid" | "user" | "logonid" | "integritylevel") {
                return Err(());
            }
        }
        let found: Vec<&Field> = self.data.iter().filter(|f| f.key == key).collect();
        // Without command line auditing the field is empty or missing.
        if translated && key == "commandline" && found.iter().all(|f| f.value.is_empty()) {
            return Err(());
        }
        if !found.is_empty() {
            return Ok(found);
        }
        if let Some(found) = get(&self.system, key) {
            return Ok(vec![found]);
        }
        let not_kept = matches!(key, "task" | "opcode" | "keywords" | "version" | "qualifiers" | "activityid" | "relatedactivityid" | "provider_guid");
        // A field 4688 does not have is not one that was empty.
        if translated || self.unreadable || not_kept {
            return Err(());
        }
        Ok(Vec::new())
    }
}

/// True, false, or None when the event does not record what is asked; `missing` collects it.
fn eval(node: &Node, rule: &Rule, event: &Event, missing: &mut BTreeSet<String>) -> Option<bool> {
    match node {
        Node::All(parts) => {
            let mut known = true;
            for part in parts {
                match eval(part, rule, event, missing) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => known = false,
                }
            }
            known.then_some(true)
        }
        Node::Any(parts) => {
            let mut known = true;
            for part in parts {
                match eval(part, rule, event, missing) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => known = false,
                }
            }
            known.then_some(false)
        }
        Node::Not(inner) => eval(inner, rule, event, missing).map(|v| !v),
        Node::Search(i) => eval(&rule.searches[*i], rule, event, missing),
        Node::Exists(key, written, wanted) => match event.field(key, rule.process_creation) {
            Ok(found) => Some(found.is_empty() != *wanted),
            Err(()) => {
                missing.insert(written.clone());
                None
            }
        },
        Node::Test(test) => {
            let value = |f: &Field| test.matcher.matches(if test.cased { &f.value } else { &f.lower });
            let Some((key, written)) = &test.field else {
                let header = event.system.iter().filter(|f| matches!(f.key.as_str(), "provider_name" | "computer"));
                if event.data.iter().chain(header).any(value) {
                    return Some(true);
                }
                if event.unreadable {
                    missing.insert("readable event data".into());
                    return None;
                }
                return Some(false);
            };
            match event.field(key, rule.process_creation) {
                Ok(found) if matches!(test.matcher, Matcher::Null) => Some(found.iter().all(|f| f.value.is_empty())),
                Ok(found) => Some(found.into_iter().any(value)),
                Err(()) => {
                    missing.insert(written.clone());
                    None
                }
            }
        }
    }
}

/// The event in a line: its description, then the values, the ones the rule asked about first.
fn details(rule: &Rule, event: &Event, description: &str) -> String {
    let asked = rule.fields.iter().filter_map(|key| event.field(key, rule.process_creation).ok().and_then(|f| f.into_iter().next()));
    let asked: Vec<&Field> = asked.filter(|f| !matches!(f.key.as_str(), "eventid" | "channel")).collect();
    let rest = event.data.iter().filter(|f| !asked.iter().any(|a| a.key == f.key));
    let mut out = description.to_string();
    let mut length = out.chars().count();
    for field in asked.iter().copied().chain(rest) {
        if field.value.is_empty() || field.value == "-" {
            continue;
        }
        if length >= MAX_DETAILS {
            break;
        }
        let part = format!("{}{}={}", if out.is_empty() { "" } else { "; " }, field.name, field.value);
        length += part.chars().count();
        out.push_str(&part);
    }
    if length > MAX_DETAILS {
        out = out.chars().take(MAX_DETAILS).chain(['…']).collect();
    }
    out
}

// ---------------------------------------------------------------- the run

struct Hit {
    rule: usize,
    time: String,
    channel: String,
    event_id: String,
    computer: String,
    details: String,
}

#[derive(Default)]
struct Tally {
    seen: usize,
    hits: usize,
    dropped: usize,
    unjudged: usize,
    missing: BTreeSet<String>,
}

fn severity(level: &str) -> u8 {
    match level {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "informational" => 4,
        _ => 5,
    }
}

fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The SigmaHQ core rules kept in tools\, used when the examiner has not picked a folder.
pub fn default_rules() -> PathBuf {
    toolmgr::home().join("tools").join("sigma").join("rules")
}

/// Run the folder's rules (`folder` empty: the default ones) over the case's event logs and
/// rebuild `sigma_hits`.
pub fn run(case: &Case, folder: &Path, progress: &dyn Fn(&str)) -> Result<Summary> {
    let default = default_rules();
    let folder = match folder.as_os_str().is_empty() {
        false => folder,
        true if default.is_dir() => &default,
        true => bail!("there are no rules in {}: choose a rules folder", default.display()),
    };
    let have = columns(case, EVENTS)?;
    if !["TimeCreated", "EventId", "Channel", "Payload"].iter().all(|c| have.iter().any(|h| h == c)) {
        bail!("this case has no parsed event logs: scan a disk or folder with the event log tool first");
    }
    progress("Sigma: reading the rules");
    let mut summary = Summary { folder: folder.to_string_lossy().into_owned(), ..Summary::default() };
    let rules = load(folder, &mut summary.skipped)?;
    summary.rules = rules.len() + summary.skipped.len();

    let wanted = [
        "TimeCreated", "EventId", "Level", "Provider", "Channel", "Computer", "UserId", "EventRecordId", "MapDescription", "Payload",
    ];
    let list: Vec<String> = wanted
        .iter()
        .map(|c| if have.iter().any(|h| h == c) { format!("coalesce(CAST(\"{c}\" AS VARCHAR), '')") } else { "''".into() })
        .collect();
    let sql = format!("SELECT {} FROM {EVENTS} WHERE rowid >= ? AND rowid < ?", list.join(", "));
    let (total, last): (i64, i64) =
        case.db.query_row(&format!("SELECT count(*), coalesce(max(rowid), -1) FROM {EVENTS}"), [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    summary.events = total as usize;

    let mut tallies: Vec<Tally> = rules.iter().map(|_| Tally::default()).collect();
    let mut hits: Vec<Hit> = Vec::new();
    // The rules that look at each (channel, event id).
    let mut looking: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut missing = BTreeSet::new();
    let (mut from, mut done) = (0, 0);
    while from <= last {
        stop::check()?;
        progress(&format!("Sigma: {} of {} events", thousands(done), thousands(summary.events)));
        let mut stmt = case.db.prepare(&sql)?;
        let rows = stmt.query_map(params![from, from + CHUNK], |r| {
            Ok(Row {
                time: r.get(0)?,
                id: r.get(1)?,
                level: r.get(2)?,
                provider: r.get(3)?,
                channel: r.get(4)?,
                computer: r.get(5)?,
                user: r.get(6)?,
                record: r.get(7)?,
                description: r.get(8)?,
                payload: r.get(9)?,
            })
        })?;
        for row in rows {
            let row = row?;
            done += 1;
            if done % 500 == 0 {
                stop::check()?;
            }
            let at = (row.channel.to_lowercase(), row.id.clone());
            let candidates = looking.entry(at).or_insert_with_key(|(channel, id)| {
                (0..rules.len()).filter(|&i| rules[i].scopes.iter().any(|s| s.covers(channel, id))).collect()
            });
            if candidates.is_empty() {
                continue;
            }
            let event = Event::new(&row);
            for &i in candidates.iter() {
                let (rule, tally) = (&rules[i], &mut tallies[i]);
                tally.seen += 1;
                missing.clear();
                match eval(&rule.condition, rule, &event, &mut missing) {
                    Some(false) => {}
                    None => {
                        tally.unjudged += 1;
                        tally.missing.append(&mut missing);
                    }
                    Some(true) if tally.hits >= MAX_HITS_PER_RULE || hits.len() >= MAX_HITS => tally.dropped += 1,
                    Some(true) => {
                        tally.hits += 1;
                        hits.push(Hit {
                            rule: i,
                            time: row.time.clone(),
                            channel: row.channel.clone(),
                            event_id: row.id.clone(),
                            computer: row.computer.clone(),
                            details: details(rule, &event, &row.description),
                        });
                    }
                }
            }
        }
        from += CHUNK;
    }

    for (rule, tally) in rules.iter().zip(&tallies) {
        let note = |reason: String| Note { file: rule.file.clone(), title: rule.title.clone(), reason };
        if tally.seen == 0 {
            summary.idle.push(note(format!("the case has no {}", rule.source)));
            continue;
        }
        summary.tested += 1;
        summary.matched += usize::from(tally.hits > 0);
        if tally.unjudged > 0 {
            let names = tally.missing.iter().cloned().collect::<Vec<_>>().join(", ");
            summary.partial.push(note(format!(
                "{} of {} events could not be judged: they do not record {names}",
                thousands(tally.unjudged),
                thousands(tally.seen)
            )));
        }
        if tally.dropped > 0 {
            summary.partial.push(note(format!("{} more hits were not kept: too many", thousands(tally.dropped))));
        }
    }
    summary.hits = hits.len();

    // The most severe first, then by time.
    hits.sort_by(|a, b| {
        let by = severity(&rules[a.rule].level).cmp(&severity(&rules[b.rule].level));
        by.then_with(|| a.time.cmp(&b.time)).then_with(|| a.rule.cmp(&b.rule))
    });
    stop::check()?;
    progress("Sigma: saving the hits");
    case.db.execute_batch(&format!(
        "BEGIN;
         DROP TABLE IF EXISTS {TABLE};
         CREATE TABLE {TABLE}(Time VARCHAR, Level VARCHAR, Title VARCHAR, RuleId VARCHAR, Channel VARCHAR, EventId VARCHAR,
           Computer VARCHAR, Details VARCHAR, RuleFile VARCHAR);"
    ))?;
    let mut appender = case.db.appender(TABLE)?;
    for hit in &hits {
        let rule = &rules[hit.rule];
        appender.append_row(params![
            hit.time, rule.level, rule.title, rule.id, hit.channel, hit.event_id, hit.computer, hit.details, rule.file
        ])?;
    }
    appender.flush()?;
    drop(appender);
    case.set(SUMMARY, &serde_json::to_string(&summary)?)?;
    case.db.execute_batch("COMMIT")?;
    Ok(summary)
}

/// What the last run said, while its hits are still in the case.
pub fn last(case: &Case) -> Result<Option<Summary>> {
    if columns(case, TABLE)?.is_empty() {
        return Ok(None);
    }
    let text: String = case
        .db
        .query_row("SELECT value FROM info WHERE key = ?", [SUMMARY], |r| r.get(0))
        .context("the summary of the Sigma run is missing")?;
    Ok(Some(serde_json::from_str(&text)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn one(detection: &str, logsource: &str) -> Result<Rule, String> {
        let text = format!("title: t\nlogsource:\n{logsource}\ndetection:\n{detection}");
        let (mut rules, mut skipped) = (Vec::new(), Vec::new());
        read_rules(&text, "t.yml", &mut rules, &mut skipped);
        match skipped.first() {
            Some(note) => Err(note.reason.clone()),
            None => Ok(rules.remove(0)),
        }
    }

    const SECURITY: &str = "  product: windows\n  service: security";
    const PROCESS: &str = "  product: windows\n  category: process_creation";

    fn event(channel: &str, id: &str, data: &[(&str, &str)]) -> Event {
        let data: Vec<_> = data.iter().map(|(n, v)| serde_json::json!({"@Name": n, "#text": v})).collect();
        Event::new(&Row {
            id: id.into(),
            channel: channel.into(),
            provider: "Made-Up-Provider".into(),
            level: "Info".into(),
            payload: serde_json::json!({"EventData": {"Data": data}}).to_string(),
            ..Row::default()
        })
    }

    fn judge(detection: &str, data: &[(&str, &str)]) -> Option<bool> {
        let rule = one(detection, SECURITY).unwrap();
        eval(&rule.condition, &rule, &event("Security", "4624", data), &mut BTreeSet::new())
    }

    #[test]
    fn values_wildcards_and_modifiers() {
        let data = [("Name", "C:\\Tools\\Sample.EXE"), ("Args", "tool /quiet -x"), ("Empty", ""), ("Ip", "::ffff:10.1.2.3"), ("N", "0x10")];
        let holds = |line: &str| judge(&format!("  s:\n    {line}\n  condition: s"), &data).unwrap();
        for line in [
            "Name: 'c:\\tools\\sample.exe'",
            "Name|endswith: '\\sample.exe'",
            "Name|startswith: 'C:\\Too'",
            "Name|contains: 'ols\\sam'",
            "Name: 'c:\\\\*\\\\sampl?.exe'",
            "Name|re: 'Sample\\.EXE$'",
            "Name|re|i: 'sample\\.exe$'",
            "Name|contains|cased: 'Sample'",
            "Name: ['nothing', '*sample*']",
            "Args|contains|all: ['quiet', 'tool']",
            "Args|contains|windash: ' -quiet'",
            "Args|contains|windash: ' /x'",
            "Ip|cidr: '10.0.0.0/8'",
            "N|gte: 16",
            "Empty: null",
            "Absent: null",
            "Empty: ''",
            "Name|exists: true",
            "Absent|exists: false",
            "name|endswith: '.exe'",
            "EventID: 4624",
            "Provider_Name: 'made-up-provider'",
            "Level: 4",
        ] {
            assert!(holds(line), "{line}");
        }
        for line in [
            "Name: 'sample.exe'",
            "Name|re: 'sample'",
            "Name|contains|cased: 'sample'",
            "Name: 'c:\\\\*\\\\sampl?.dll'",
            "Args|contains|all: ['quiet', 'loud']",
            "Args|contains: ' -quiet'",
            "Ip|cidr: '192.168.0.0/16'",
            "N|lt: 16",
            "Name: null",
            "Absent: 'x'",
            "Absent: ''",
            "EventID: 4625",
        ] {
            assert!(!holds(line), "{line}");
        }
        // An escaped star is a star.
        assert_eq!(judge("  s:\n    A: 'a\\*'\n  condition: s", &[("A", "ab")]), Some(false));
        assert_eq!(judge("  s:\n    A: 'a\\*'\n  condition: s", &[("A", "a*")]), Some(true));
    }

    #[test]
    fn maps_lists_keywords_and_conditions() {
        let data = [("A", "one"), ("B", "two")];
        let detection = "  sel_a:\n    A: one\n  sel_b:\n    B: nope\n  _hidden:\n    A: one\n  words:\n    - 'tw'\n    - 'zzz'\n  maps:\n    - A: nope\n    - A: one\n      B: two\n  condition: ";
        for (condition, expected) in [
            ("sel_a", true),
            ("sel_a and sel_b", false),
            ("sel_a or sel_b", true),
            ("sel_a and not sel_b", true),
            ("not (sel_a or sel_b)", false),
            ("sel_b or sel_a and sel_b", false),
            ("1 of sel_*", true),
            ("all of sel_*", false),
            ("1 of them", true),
            ("all of them", false),
            ("words and maps", true),
        ] {
            assert_eq!(judge(&format!("{detection}{condition}"), &data), Some(expected), "{condition}");
        }
        assert_eq!(judge("  k:\n    '|all':\n      - on\n      - tw\n  condition: k", &data), Some(true));
        assert_eq!(judge("  s:\n    A: one\n  condition:\n    - s and not s\n    - s", &data), Some(true));
    }

    #[test]
    fn what_can_not_be_judged_is_said() {
        for (detection, logsource, reason) in [
            ("  s:\n    A|base64offset: x\n  condition: s", SECURITY, "modifier"),
            ("  s:\n    A: x\n  condition: s | count() > 5", SECURITY, "aggregation"),
            ("  s:\n    A: x\n  timeframe: 1m\n  condition: s", SECURITY, "time frame"),
            ("  s:\n    A: x\n  condition: s and t", SECURITY, "\"t\""),
            ("  s:\n    A: x\n  condition: (s", SECURITY, "parenthesis"),
            ("  s:\n    A|re: '(?<=a)b'\n  condition: s", SECURITY, "regular expression"),
            ("  s:\n    A: x\n  condition: s", "  product: linux", "linux"),
            ("  s:\n    A: x\n  condition: s", "  product: windows\n  service: nonesuch", "not known"),
            ("  s:\n    A: x\n  condition: s", "  category: webserver", "category"),
            ("  s:\n    A: x\n  condition: s", "  definition: x", "no log source"),
        ] {
            let why = one(detection, logsource).unwrap_err();
            assert!(why.contains(reason), "{why}");
        }
        let deep = format!("  s:\n    A: x\n  condition: {}s", "not ".repeat(5000));
        assert!(one(&deep, SECURITY).unwrap_err().contains("deeply"));
    }

    #[test]
    fn process_creation_reads_4688_under_sysmon_names() {
        let security = event(
            "Security",
            "4688",
            &[("NewProcessName", "C:\\x\\made.exe"), ("NewProcessId", "0x10"), ("ProcessId", "0x8"), ("SubjectUserName", "bo"), ("SubjectDomainName", "LAB"), ("CommandLine", "")],
        );
        let judge = |detection: &str| {
            let rule = one(detection, PROCESS).unwrap();
            let mut missing = BTreeSet::new();
            (eval(&rule.condition, &rule, &security, &mut missing), missing.into_iter().collect::<Vec<_>>().join(","))
        };
        assert_eq!(judge("  s:\n    Image|endswith: '\\made.exe'\n    ProcessId: 16\n    ParentProcessId: 8\n    User: 'LAB\\bo'\n  condition: s").0, Some(true));
        // Command lines were not logged and 4688 has no original name: neither is a "no".
        assert_eq!(judge("  s:\n    CommandLine|contains: x\n  condition: s"), (None, "CommandLine".into()));
        assert_eq!(judge("  s:\n    OriginalFileName: x\n  condition: not s"), (None, "OriginalFileName".into()));
        assert_eq!(judge("  s:\n    ParentImage|endswith: x\n  condition: s"), (None, "ParentImage".into()));
        // What is known decides when it can.
        assert_eq!(judge("  a:\n    Image|endswith: '.exe'\n  b:\n    OriginalFileName: x\n  condition: a or b").0, Some(true));
        assert_eq!(judge("  a:\n    Image|endswith: '.dll'\n  b:\n    OriginalFileName: x\n  condition: a and b").0, Some(false));
    }

    #[test]
    fn payload_shapes() {
        let read = |json: &str| {
            let mut out = Vec::new();
            assert!(payload(json, &mut out));
            out.into_iter().map(|f| format!("{}={}", f.name, f.value)).collect::<Vec<_>>().join(";")
        };
        assert_eq!(read(r##"{"EventData":{"Data":{"@Name":"a","#text":"1"}}}"##), "a=1");
        assert_eq!(read(r#"{"EventData":{"Data":"x, y","Binary":""}}"#), "Binary=;Data=x, y");
        assert_eq!(read(r#"{"EventData":""}"#), "");
        assert_eq!(read(r#"{"UserData":{"LogFileCleared":{"SubjectUserName":"bo"}}}"#), "SubjectUserName=bo");
        assert!(!payload("{broken", &mut Vec::new()));
    }

    #[test]
    fn a_run_fills_the_table_and_the_summary() {
        let root: PathBuf = std::env::temp_dir().join(format!("ah-sigma-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let rules = root.join("rules");
        std::fs::create_dir_all(rules.join("more")).unwrap();
        let write = |name: &str, title: &str, level: &str, source: &str, line: &str| {
            let text = format!("title: {title}\nid: id-{title}\nlevel: {level}\nlogsource:\n  product: windows\n  {source}\ndetection:\n  s:\n    {line}\n  condition: s\n");
            std::fs::write(rules.join(name), text).unwrap();
        };
        write("a.yml", "Low one", "low", "service: security", "LogonType: 10");
        write("more/b.yaml", "High one", "high", "service: system", "ServiceName: 'made up'");
        write("c.yml", "Idle one", "high", "service: sysmon", "Image: x");
        write("d.yml", "Skipped one", "high", "service: nonesuch", "A: x");
        write("e.yml", "Partial one", "low", "category: process_creation", "OriginalFileName: x");
        std::fs::write(rules.join("notes.txt"), "not a rule").unwrap();

        let case = Case::open(&root.join("case")).unwrap();
        assert!(run(&case, &rules, &|_| {}).is_err(), "no event logs yet");
        case.db
            .execute_batch(
                r##"CREATE TABLE evtxecmd_evtx(TimeCreated VARCHAR, EventId VARCHAR, Channel VARCHAR, Computer VARCHAR, Payload VARCHAR, MapDescription VARCHAR);
                INSERT INTO evtxecmd_evtx VALUES
                 ('2030-01-01 10:00:00', '4624', 'Security', 'PC', '{"EventData":{"Data":[{"@Name":"LogonType","#text":"10"}]}}', 'Logon'),
                 ('2030-01-01 10:00:01', '4624', 'Security', 'PC', '{"EventData":{"Data":[{"@Name":"LogonType","#text":"3"}]}}', 'Logon'),
                 ('2030-01-01 11:00:00', '7045', 'System', 'PC', '{"EventData":{"Data":[{"@Name":"ServiceName","#text":"Made Up"}]}}', NULL),
                 ('2030-01-01 12:00:00', '4688', 'Security', 'PC', '{"EventData":{"Data":[{"@Name":"NewProcessName","#text":"a.exe"}]}}', NULL);"##,
            )
            .unwrap();
        assert!(last(&case).unwrap().is_none());
        for _ in 0..2 {
            let summary = run(&case, &rules, &|_| {}).unwrap();
            assert_eq!((summary.rules, summary.tested, summary.matched, summary.hits, summary.events), (5, 3, 2, 2, 4));
            assert_eq!((summary.skipped.len(), summary.idle.len(), summary.partial.len()), (1, 1, 1));
            assert!(summary.partial[0].reason.contains("OriginalFileName"));
            assert_eq!(last(&case).unwrap().unwrap().hits, 2);
        }
        let found: String = case
            .db
            .query_row("SELECT string_agg(Level || ' ' || Title || ' ' || EventId || ' ' || Details, ' | ') FROM sigma_hits", [], |r| r.get(0))
            .unwrap();
        assert_eq!(found, "high High one 7045 ServiceName=Made Up | low Low one 4624 Logon; LogonType=10");
        // With no folder picked, the rules in tools\ are used; a fresh checkout has none.
        if default_rules().is_dir() {
            let summary = run(&case, Path::new(""), &|_| {}).unwrap();
            assert_eq!(summary.folder, default_rules().to_string_lossy());
            assert!(summary.rules > 500 && summary.tested > 0, "{} {}", summary.rules, summary.tested);
        } else {
            crate::toolmgr::skipped("a run of the downloaded Sigma rules: tools\\sigma\\rules is not there");
        }
        drop(case);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
