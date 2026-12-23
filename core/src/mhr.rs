//! Team Cymru's Malware Hash Registry: which share of antivirus engines detect a file. No key,
//! up to 1000 hashes per connection, free for non-commercial use. The query is plain text.
//! https://hash.cymru.com/docs_whois
use crate::evidence::{unix_time, Item, Source};
use crate::{ingest, native, stop, web};
use anyhow::{bail, Context, Result};
use sha1::{Digest, Sha1};
use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

const HOST: &str = "hash.cymru.com:43";
const BATCH: usize = 1000;
const MAX_SIZE: u64 = 512 * 1024 * 1024;

/// None: the registry has no data for the hash.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize)]
pub struct Seen {
    pub percent: u32,
    pub when: i64,
}

pub struct Asked {
    pub files: usize,
    pub hashes: usize,
    pub detected: usize,
}

/// Ask about one file on disk; returns its SHA-1 with the answer.
pub fn file(path: &Path) -> Result<(String, Option<Seen>)> {
    let sha1 = web::file_hash::<Sha1>(path)?;
    let found = ask(&[sha1.as_str()])?;
    let seen = *found.get(&sha1).context("hash.cymru.com did not answer for this file")?;
    Ok((sha1, seen))
}

/// SHA-1 (lower case) to the answer. A hash missing from the map got no answer.
pub fn ask(hashes: &[&str]) -> Result<HashMap<String, Option<Seen>>> {
    if hashes.iter().any(|h| h.len() != 40 || !h.bytes().all(|b| b.is_ascii_hexdigit())) {
        bail!("not a SHA-1 value");
    }
    let address = HOST.to_socket_addrs().context("hash.cymru.com was not found")?.next().context("hash.cymru.com has no address")?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(15)).context("hash.cymru.com could not be reached")?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    stream.write_all(format!("begin\n{}\nend\n", hashes.join("\n")).as_bytes())?;
    let mut answer = Vec::new();
    stream.take(1 << 20).read_to_end(&mut answer)?;
    let found = read(&String::from_utf8_lossy(&answer));
    if found.is_empty() && !hashes.is_empty() {
        bail!("hash.cymru.com gave no usable answer");
    }
    Ok(found)
}

fn read(text: &str) -> HashMap<String, Option<Seen>> {
    let mut found = HashMap::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [hash, when, percent] = parts[..] else { continue };
        let seen = match (percent, percent.parse(), when.parse()) {
            ("NO_DATA", _, _) => None,
            (_, Ok(percent), Ok(when)) => Some(Seen { percent, when }),
            _ => continue,
        };
        found.insert(hash.to_ascii_lowercase(), seen);
    }
    found
}

/// Look up every chosen file and write `mhr.csv`.
pub fn check(source: &Source, items: &[&Item], out: &Path) -> Result<Asked> {
    std::fs::create_dir_all(out)?;
    let mut files = Vec::new();
    for item in items {
        stop::check()?;
        if item.size == 0 || item.path.ends_with(".FileSlack") {
            continue;
        }
        let sha1 = (item.size <= MAX_SIZE).then(|| source.read(item).ok()).flatten().map(|d| format!("{:x}", Sha1::digest(&d)));
        files.push((item.path.clone(), sha1));
    }
    let hashes: BTreeSet<&str> = files.iter().filter_map(|f| f.1.as_deref()).collect();
    let hashes: Vec<&str> = hashes.into_iter().collect();
    let mut found = HashMap::new();
    for batch in hashes.chunks(BATCH) {
        stop::check()?;
        found.extend(ask(batch)?);
    }
    let mut rows: Vec<Vec<String>> = files
        .iter()
        .map(|(path, sha1)| {
            let sha1 = sha1.clone().unwrap_or_default();
            let (result, percent, when) = match found.get(&sha1) {
                Some(Some(s)) if s.percent > 0 => ("detected", s.percent.to_string(), date(s.when)),
                Some(Some(s)) => ("not detected", "0".into(), date(s.when)),
                Some(None) => ("no data", String::new(), String::new()),
                None => ("not asked", String::new(), String::new()),
            };
            vec![ingest::user_of_path(path).unwrap_or_default(), path.clone(), result.into(), percent, when, sha1]
        })
        .collect();
    rows.sort_by_key(|r| (["detected", "no data", "not asked", "not detected"].iter().position(|s| *s == r[2]), r[1].clone()));
    let columns = ["User", "path", "result", "detection_percent", "last_seen", "sha1"];
    native::write_csv(&out.join("mhr.csv"), &columns, &rows)?;
    let detected = rows.iter().filter(|r| r[2] == "detected").count();
    Ok(Asked { files: rows.len(), hashes: hashes.len(), detected })
}

/// Seconds since 1970 as a date.
fn date(seconds: i64) -> String {
    let at = u64::try_from(seconds).ok().and_then(|s| UNIX_EPOCH.checked_add(Duration::from_secs(s)));
    at.and_then(|t| unix_time(Ok(t))).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_answers_are_read() {
        let text = "# Bulk Mode; hash.cymru.com\n# SHA1|SHA256|MD5 TIME(unitx_t) DETECTION_PERCENT\nAA 1616175802 NO_DATA\nbb 1612027684 29\nerror line\n";
        let found = read(text);
        assert_eq!(found.len(), 2);
        assert_eq!(found["aa"], None);
        assert_eq!(found["bb"], Some(Seen { percent: 29, when: 1612027684 }));
    }
}
