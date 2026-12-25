//! What the messages inside a conversation say: certificates, lookups, web requests, TLS
//! greetings, the names of computers and users, and passwords sent as they are.
use super::capture::{Capture, Credential, Dns, Http, Shown, Tls};
use super::decode::{attachment, record_type, reply_code};
use super::Packet;
use crate::x509;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::net::IpAddr;

impl Capture {
    /// The certificate a server shows, the first of its chain. TLS 1.3 sends it encrypted.
    pub(super) fn certificate(&mut self, p: &Packet, flow: &str, (source, destination): (&str, &str), from: &str, time: &str) {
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

    pub(super) fn lookup(&mut self, p: &Packet, flow: &str, source: &str, destination: &str, time: &str) {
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

    pub(super) fn web(&mut self, p: &Packet, flow: &str, (source, destination): (&str, &str), (from, to): (&str, &str), time: &str) {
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

    pub(super) fn greeting(&mut self, p: &Packet, flow: &str, source: &str, destination: &str, port: &str, time: &str) {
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
    pub(super) fn lease(&mut self, p: &Packet) {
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
    pub(super) fn who(&mut self, p: &Packet, source: &str, mac: &str) {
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
    pub(super) fn sign_in(&mut self, p: &Packet, flow: &str, source: &str, destination: &str, time: &str) {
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
}
