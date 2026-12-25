//! What is gathered from the packets, and the conversations they make up.
use super::decode::{carried, ends, host_name, inner, seconds_of, time_of, transport};
use super::Packet;
use crate::pcapng::Owners;
use crate::x509;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

#[derive(Default)]
pub(super) struct Side {
    pub(super) address: String,
    pub(super) port: String,
    pub(super) packets: u64,
    pub(super) bytes: u64,
}

#[derive(Default)]
pub(super) struct Conversation {
    pub(super) protocol: String,
    pub(super) stream: String,
    /// The side of the first packet, and the other.
    pub(super) sides: [Side; 2],
    /// Which side opened it, once a TCP handshake says.
    pub(super) opened_by: Option<usize>,
    /// The handshake was answered; which side reset it first; a side said it was done.
    pub(super) accepted: bool,
    pub(super) reset_by: Option<usize>,
    pub(super) finished: bool,
    pub(super) first: (f64, String),
    pub(super) last: (f64, String),
    /// The processes whose packets these are, where the capture says.
    pub(super) pids: BTreeSet<u32>,
}

impl Conversation {
    /// The index of the side that started it. Without a handshake, a low port answering a high one
    /// is taken to be the server, as a capture can begin in the middle.
    pub(super) fn opener(&self) -> usize {
        let port = |i: usize| self.sides[i].port.parse::<u32>().unwrap_or(0);
        self.opened_by.unwrap_or_else(|| usize::from(port(0) > 0 && port(0) < 1024 && port(1) >= 1024))
    }

    /// How a TCP connection went, in the words used for Zeek's logs too.
    pub(super) fn state(&self) -> &'static str {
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

pub(super) struct Dns {
    pub(super) time: String,
    pub(super) client: String,
    pub(super) server: String,
    pub(super) query: String,
    pub(super) kind: String,
    pub(super) reply: String,
    pub(super) answers: Vec<String>,
    pub(super) frame: u64,
}

#[derive(Default)]
pub(super) struct Http {
    pub(super) time: String,
    pub(super) client: String,
    pub(super) server: String,
    pub(super) port: String,
    pub(super) method: String,
    pub(super) host: String,
    pub(super) url: String,
    pub(super) agent: String,
    pub(super) referrer: String,
    pub(super) status: String,
    pub(super) content_type: String,
    pub(super) content_length: String,
    pub(super) file_name: String,
    pub(super) frame: u64,
    pub(super) filter: String,
    pub(super) pid: Option<u32>,
}

pub(super) struct Tls {
    pub(super) time: String,
    pub(super) client: String,
    pub(super) server: String,
    pub(super) port: String,
    pub(super) name: String,
    pub(super) ja3: String,
    pub(super) ja4: String,
    pub(super) frame: u64,
    pub(super) filter: String,
    pub(super) pid: Option<u32>,
}

/// A certificate a server showed.
pub(super) struct Shown {
    pub(super) time: String,
    pub(super) client: String,
    pub(super) server: String,
    pub(super) port: String,
    pub(super) certificate: x509::Certificate,
    pub(super) sha256: String,
    pub(super) filter: String,
    pub(super) pid: Option<u32>,
}

/// What a local address is known as.
#[derive(Default)]
pub(super) struct Host {
    pub(super) mac: String,
    pub(super) names: BTreeSet<String>,
    pub(super) users: BTreeSet<String>,
    pub(super) seen: BTreeSet<&'static str>,
}

pub(super) struct Credential {
    pub(super) time: String,
    pub(super) protocol: &'static str,
    pub(super) client: String,
    pub(super) server: String,
    pub(super) user: String,
    pub(super) password: String,
    pub(super) filter: String,
}

/// Everything gathered from the packets, one at a time.
#[derive(Default)]
pub(super) struct Capture {
    pub(super) packets: u64,
    pub(super) bytes: u64,
    pub(super) without_ip: u64,
    pub(super) first: (f64, String),
    pub(super) last: (f64, String),
    pub(super) conversations: Vec<Conversation>,
    pub(super) by_key: HashMap<(String, String), usize>,
    pub(super) dns: Vec<Dns>,
    /// The latest row of a question: conversation, id, name and type.
    pub(super) asked: HashMap<(String, String, String, String), usize>,
    /// Answers already listed, by the question's row.
    pub(super) answered: HashSet<(usize, String)>,
    pub(super) http: Vec<Http>,
    /// Requests of a conversation still waiting for their responses, which come in the same order.
    pub(super) waiting: HashMap<String, VecDeque<usize>>,
    /// Where the last whole web message of each direction of a conversation was.
    pub(super) whole: HashMap<(String, String, String), u64>,
    /// Directions whose unfinished message was already taken.
    pub(super) cut: HashSet<(String, String, String)>,
    pub(super) tls: Vec<Tls>,
    pub(super) greeted: HashSet<(String, String, String)>,
    pub(super) certificates: Vec<Shown>,
    /// Server address, port and certificate already listed.
    pub(super) shown: HashSet<(String, String, String)>,
    /// Names the capture itself gives an address: DNS answers, TLS server names, HTTP hosts.
    pub(super) names: HashMap<String, BTreeSet<String>>,
    /// Addresses with more names than are listed.
    pub(super) crowded: HashSet<String>,
    pub(super) hosts: BTreeMap<IpAddr, Host>,
    /// What DHCP told of a network card: the name it gave itself and the address it got.
    pub(super) leases: BTreeMap<String, (BTreeSet<String>, BTreeSet<IpAddr>)>,
    pub(super) credentials: Vec<Credential>,
    /// The user name a conversation sent, waiting for its password.
    pub(super) signing_in: HashMap<String, String>,
    pub(super) owners: Owners,
    /// The file's records do not line up with tshark's frames, so no packet can be given a process.
    pub(super) unmatched: bool,
}

impl Capture {
    pub(super) fn named(&mut self, address: &str, name: &str) {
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

    pub(super) fn add(&mut self, p: &Packet) {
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
                if !p.get("http.request.method").is_empty() || !p.get("http.response.code").is_empty() {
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
    pub(super) fn unfinished(&mut self, p: &Packet) {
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
}
