//! What a TLS server's certificate says of itself: just enough DER to name who it is for, who
//! vouched for it and when it is valid. It comes from a capture, so every length is checked.

#[derive(Default, Debug)]
pub(crate) struct Certificate {
    pub subject: String,
    pub issuer: String,
    /// "YYYY-MM-DD HH:MM:SS", UTC.
    pub not_before: String,
    pub not_after: String,
    /// The issuer is the subject itself.
    pub self_signed: bool,
    /// The names and addresses it is for.
    pub alt_names: Vec<String>,
    pub serial: String,
}

const LISTED: usize = 30;

/// The first item of `data`: its tag, its content and what follows it.
fn item(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let mut length = usize::from(first);
    if first & 0x80 != 0 {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || count > rest.len() {
            return None;
        }
        length = rest[..count].iter().fold(0, |n, &b| n << 8 | usize::from(b));
        rest = &rest[count..];
    }
    (length <= rest.len()).then(|| (tag, &rest[..length], &rest[length..]))
}

/// The items inside a sequence or set, in order.
fn items(mut data: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, content, rest) = item(data)?;
        data = rest;
        Some((tag, content))
    })
}

fn text(tag: u8, bytes: &[u8]) -> String {
    match tag {
        // BMPString: two bytes a character.
        0x1e => String::from_utf16_lossy(&bytes.chunks_exact(2).map(|p| u16::from_be_bytes([p[0], p[1]])).collect::<Vec<_>>()),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// "CN=example.com, O=Example"
fn name(data: &[u8]) -> String {
    let mut parts = Vec::new();
    for (_, set) in items(data).take(LISTED) {
        for (_, pair) in items(set).take(4) {
            let mut fields = items(pair);
            let (Some((0x06, oid)), Some((tag, value))) = (fields.next(), fields.next()) else { continue };
            let key = match oid {
                [0x55, 4, 3] => "CN",
                [0x55, 4, 6] => "C",
                [0x55, 4, 7] => "L",
                [0x55, 4, 8] => "ST",
                [0x55, 4, 10] => "O",
                [0x55, 4, 11] => "OU",
                [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1] => "E",
                _ => continue,
            };
            parts.push(format!("{key}={}", text(tag, value)));
        }
    }
    parts.join(", ")
}

/// UTCTime "YYMMDDHHMMSSZ" or GeneralizedTime "YYYYMMDDHHMMSSZ".
fn time(tag: u8, bytes: &[u8]) -> Option<String> {
    let digits = std::str::from_utf8(bytes).ok()?.trim_end_matches('Z');
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let full = match (tag, digits.len()) {
        // Two-digit years below 50 are this century.
        (0x17, 12) => format!("{}{digits}", if &digits[..2] < "50" { "20" } else { "19" }),
        (0x18, 14) => digits.to_string(),
        _ => return None,
    };
    let part = |from: usize, to: usize| &full[from..to];
    Some(format!("{}-{}-{} {}:{}:{}", part(0, 4), part(4, 6), part(6, 8), part(8, 10), part(10, 12), part(12, 14)))
}

/// The subjectAltName extension's DNS names and addresses.
fn alternative_names(extensions: &[u8]) -> Vec<String> {
    let Some((0x30, list, _)) = item(extensions) else { return Vec::new() };
    for (_, extension) in items(list) {
        let mut fields = items(extension);
        if fields.next() != Some((0x06, &[0x55, 0x1d, 0x11][..])) {
            continue;
        }
        // An optional "critical" flag comes before the value.
        let Some((_, value)) = fields.find(|(tag, _)| *tag == 0x04) else { break };
        let Some((0x30, names, _)) = item(value) else { break };
        return items(names)
            .filter_map(|(tag, bytes)| match (tag, bytes.len()) {
                (0x82, _) => Some(String::from_utf8_lossy(bytes).into_owned()),
                (0x87, 4) => Some(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).to_string()),
                (0x87, 16) => Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).to_string()),
                _ => None,
            })
            .take(LISTED)
            .collect();
    }
    Vec::new()
}

pub(crate) fn parse(der: &[u8]) -> Option<Certificate> {
    let (0x30, certificate, _) = item(der)? else { return None };
    let (0x30, body, _) = item(certificate)? else { return None };
    let mut fields = items(body).peekable();
    // [0] holds the version; the oldest certificates leave it out.
    fields.next_if(|(tag, _)| *tag == 0xa0);
    let (0x02, serial) = fields.next()? else { return None };
    fields.next()?; // signature algorithm
    let (0x30, issuer) = fields.next()? else { return None };
    let (0x30, validity) = fields.next()? else { return None };
    let (0x30, subject) = fields.next()? else { return None };
    let mut dates = items(validity);
    let ((from_tag, from), (to_tag, to)) = (dates.next()?, dates.next()?);
    Some(Certificate {
        subject: name(subject),
        issuer: name(issuer),
        // A date in an odd form is left blank; the certificate is still one that was shown.
        not_before: time(from_tag, from).unwrap_or_default(),
        not_after: time(to_tag, to).unwrap_or_default(),
        self_signed: issuer == subject,
        alt_names: fields.find(|(tag, _)| *tag == 0xa3).map(|(_, e)| alternative_names(e)).unwrap_or_default(),
        serial: serial.iter().take(40).map(|b| format!("{b:02x}")).collect(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let content = parts.concat();
        let mut out = vec![tag];
        if content.len() < 128 {
            out.push(content.len() as u8);
        } else {
            out.push(0x82);
            out.extend((content.len() as u16).to_be_bytes());
        }
        out.extend(content);
        out
    }

    fn common_name(value: &str) -> Vec<u8> {
        der(0x30, &[&der(0x31, &[&der(0x30, &[&der(0x06, &[&[0x55, 4, 3]]), &der(0x0c, &[value.as_bytes()])])])])
    }

    /// A made-up certificate, unsigned: only what `parse` reads is real.
    pub(crate) fn certificate(subject: &str, issuer: &str, until: &str) -> Vec<u8> {
        let names = der(0x30, &[&der(0x82, &[subject.as_bytes()]), &der(0x87, &[&[203, 0, 113, 7]])]);
        let extension = der(0x30, &[&der(0x06, &[&[0x55, 0x1d, 0x11]]), &der(0x04, &[&names])]);
        let algorithm = der(0x30, &[&der(0x06, &[&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]]), &der(0x05, &[])]);
        let body = der(0x30, &[
            &der(0xa0, &[&der(0x02, &[&[2]])]),
            &der(0x02, &[&[0x0a, 0xbc]]),
            &algorithm,
            &common_name(issuer),
            &der(0x30, &[&der(0x17, &[b"200101000000Z"]), &der(0x18, &[until.as_bytes()])]),
            &common_name(subject),
            &der(0x30, &[&algorithm, &der(0x03, &[&[0; 140]])]),
            &der(0xa3, &[&der(0x30, &[&extension])]),
        ]);
        der(0x30, &[&body, &algorithm, &der(0x03, &[&[0; 5]])])
    }

    #[test]
    fn names_dates_and_addresses_are_read_and_damage_is_refused() {
        let found = parse(&certificate("files.example.com", "files.example.com", "20300101000000Z")).unwrap();
        assert_eq!(found.subject, "CN=files.example.com");
        assert_eq!((found.not_before.as_str(), found.not_after.as_str()), ("2020-01-01 00:00:00", "2030-01-01 00:00:00"));
        assert!(found.self_signed);
        assert_eq!(found.alt_names, ["files.example.com", "203.0.113.7"]);
        assert_eq!(found.serial, "0abc");
        let other = certificate("www.example.com", "Example CA", "20300101000000Z");
        assert!(!parse(&other).unwrap().self_signed);
        assert_eq!(parse(&certificate("a", "a", "203001010000+00Z")).unwrap().not_after, "");
        // Cut anywhere, or with a length that runs past the end: nothing, and no panic.
        for end in 0..other.len() {
            assert!(parse(&other[..end]).is_none());
        }
        assert!(parse(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
    }
}
