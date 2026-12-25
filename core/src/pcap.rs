//! Packet captures, read by the tshark of an installed Wireshark, run as a separate program. Its
//! tables all start with "pcap_", so disk, memory and capture runs of one case leave each other alone.
//!
//! A capture is untrusted input: tshark gets an argument list, looks no name up, and is never asked
//! to write out what was transferred (that can be live malware). Only packet fields are read.

mod capture;
mod decode;
mod messages;
mod notices;
mod report;
mod store;
#[cfg(test)]
mod tests;
mod wireshark;

pub(crate) use decode::{carried, ends, inner, time_of, transport};
pub(crate) use store::{prepare, publish, Source, Table};
pub(crate) use wireshark::{check_format, tshark, tshark_pass, Packet};

use crate::case::{check_location, Case};
use crate::defs::Tool;
use crate::engine::{utc_text, Progress};
use crate::pcapng;
use crate::{stop, toolmgr};
use anyhow::{bail, Result};
use capture::Capture;
use std::path::Path;
use std::time::{Instant, SystemTime};
use wireshark::tshark_with;

const TOOLS: &str = include_str!("../pcap.yaml");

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
    let hash = crate::evidence::hash_input(&file, "capture", progress, &Default::default())?;
    let sha256 = hash.sha256.clone();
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
    let input = source.file.clone();
    publish(case, tables, source, progress)?;
    {
        let _loading = crate::gate::wait(&case.folder);
        case.note_input("capture", &input, Some(&hash), "")?;
    }
    progress(&format!("Capture analysed in {:.1} s", total.elapsed().as_secs_f32()));
    Ok(failed)
}
