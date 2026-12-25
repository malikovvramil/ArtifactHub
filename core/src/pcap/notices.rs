//! What stands out of the traffic as a whole: scans, password guessing, data carried out as DNS
//! names and doubtful certificates.
use super::capture::Capture;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// This many ports of one address, or addresses at one port, tried in vain is a scan.
const MANY_TRIED: usize = 15;

/// This many connections to one login service within this time is more than a person makes.
const GUESSING_TRIES: usize = 100;
const GUESSING_SECONDS: f64 = 600.0;

/// The services that ask for a password at the start of a connection. Web ports are left out:
/// a browser opens hundreds of those.
pub(super) fn login_service(port: u16) -> Option<&'static str> {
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
pub(super) fn busiest(sorted: &[(f64, &str)], seconds: f64) -> usize {
    let (mut start, mut most) = (0, 0);
    for (end, (at, _)) in sorted.iter().enumerate() {
        while at - sorted[start].0 > seconds {
            start += 1;
        }
        most = most.max(end - start + 1);
    }
    most
}

impl Capture {
    /// What stands out of the traffic as a whole, one row a finding.
    pub(super) fn notices(&self) -> Vec<Vec<String>> {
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
        #[allow(clippy::type_complexity)] // (source, target, port) -> (time, shown time)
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
        #[allow(clippy::type_complexity)] // (client, domain) -> (names, names asked for text, first time)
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
}
