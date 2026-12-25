use super::capture::{Capture, Conversation, Dns, Side};
use super::decode::{attachment, time_of, transport};
use super::notices::{busiest, login_service};
use super::store::{cell, LONGEST};
use super::wireshark::packets;
use serde_json::Map;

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
    let Ok(exe) = tshark() else {
        crate::toolmgr::skipped("certificates, connection states and scans: tshark is not installed");
        return;
    };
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
    assert_eq!(table(std::slice::from_ref(&inside), "pcap_conversations", &["Protocol", "Source", "Destination", "DestinationPort", "Names"]), ["TCP|10.0.0.5|203.0.113.7|443|"]);
    assert_eq!(table(&[inside], "pcap_tls", &["Client", "Server"]), ["10.0.0.5|203.0.113.7"]);
    assert!(cell(&"x".repeat(LONGEST + 1)).ends_with("(cut)\""));
}

/// Needs tshark: its frame numbers have to be those the processes are matched by.
#[test]
fn packets_are_given_to_their_processes() {
    use crate::pcapng::tests::{file, packet_block, process_block};
    if tshark().is_err() {
        crate::toolmgr::skipped("packets are given to their processes: tshark is not installed");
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
        crate::toolmgr::skipped("unfinished and reordered messages: tshark is not installed");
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
        crate::toolmgr::skipped("a capture reaches the tables and the timeline: tshark is not installed");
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
