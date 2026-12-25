//! What the values of a packet's fields mean.
use super::Packet;
use crate::evidence;
use std::time::{Duration, UNIX_EPOCH};

/// "1700000000.020000000" -> "2023-11-14 22:13:20.020000" (UTC)
pub(crate) fn time_of(epoch: &str) -> String {
    let (seconds, fraction) = epoch.split_once('.').unwrap_or((epoch, ""));
    let Ok(seconds) = seconds.parse::<u32>() else { return String::new() };
    let Some(whole) = evidence::unix_time(Ok(UNIX_EPOCH + Duration::from_secs(seconds.into()))) else { return String::new() };
    let micros: String = fraction.chars().chain(std::iter::repeat('0')).take(6).collect();
    format!("{whole}.{micros}")
}

pub(super) fn seconds_of(epoch: &str) -> f64 {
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
pub(super) fn host_name(name: &str) -> bool {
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

pub(super) fn record_type(number: &str) -> &str {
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

pub(super) fn reply_code(number: &str) -> &str {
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
pub(super) fn attachment(line: &str) -> Option<String> {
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
