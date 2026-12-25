//! The rows of each table, made from what was gathered.
use super::capture::{Capture, Conversation, Http};
use super::decode::time_of;
use super::Table;
use crate::pcapng;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

impl Capture {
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
    pub(super) fn attribute(&self, tables: &mut [Table]) {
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
    pub(super) fn tables(&self, file: &Path, sha256: &str) -> Vec<Table> {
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
