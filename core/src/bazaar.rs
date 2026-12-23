//! MalwareBazaar (abuse.ch): a collection of malware samples, so a listed file is a strong sign and
//! an unlisted one says nothing. Needs the examiner's own free key; not-for-profit use.
//! https://bazaar.abuse.ch/api/
use crate::engine::Progress;
use crate::evidence::{Item, Source};
use crate::{ingest, native, stop, web};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

pub const KEY: &str = "mb";
const MAX_SIZE: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Report {
    /// "listed" or "not listed".
    pub result: String,
    pub family: String,
    pub name: String,
    pub first_seen: String,
    pub tags: String,
}

pub struct Asked {
    pub files: usize,
    pub hashes: usize,
    pub listed: usize,
    pub unanswered: usize,
    pub problem: Option<String>,
}

/// Ask about one SHA-256.
pub fn lookup(sha256: &str) -> Result<Report> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("not a SHA-256 value");
    }
    let key = web::key(KEY)?;
    let config = format!(
        "url = \"https://mb-api.abuse.ch/api/v1/\"\nheader = \"Auth-Key: {key}\"\ndata = \"query=get_info&hash={sha256}\"\n"
    );
    let (status, body) = web::curl(&config).context("MalwareBazaar could not be reached")?;
    read(status, &body)
}

fn read(status: u16, body: &str) -> Result<Report> {
    match status {
        200 => {}
        401 | 403 => bail!("MalwareBazaar did not accept the key"),
        429 => bail!("MalwareBazaar asks to slow down; try again later"),
        _ => bail!("MalwareBazaar answered with status {status}"),
    }
    let json: serde_json::Value = serde_json::from_str(body).context("the answer could not be read")?;
    match json["query_status"].as_str().unwrap_or("") {
        "hash_not_found" => Ok(Report { result: "not listed".into(), ..Report::default() }),
        "ok" => {
            let sample = &json["data"][0];
            let text = |k: &str| sample[k].as_str().unwrap_or("").to_string();
            let tags: Vec<&str> = sample["tags"].as_array().map(|t| t.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
            Ok(Report {
                result: "listed".into(),
                family: text("signature"),
                name: text("file_name"),
                first_seen: text("first_seen"),
                tags: tags.join(", "),
            })
        }
        other => bail!("MalwareBazaar answered: {other}"),
    }
}

/// Look up every chosen file, one request per hash, and write `bazaar.csv`.
pub fn check(source: &Source, items: &[&Item], out: &Path, progress: Progress) -> Result<Asked> {
    web::key(KEY)?;
    std::fs::create_dir_all(out)?;
    let mut answers: HashMap<String, Option<Report>> = HashMap::new();
    let mut files = Vec::new();
    let mut problem = None;
    let mut failed_in_a_row = 0;
    let chosen: Vec<&&Item> = items.iter().filter(|i| i.size > 0 && !i.path.ends_with(".FileSlack")).collect();
    let mut said = Instant::now();
    for (number, item) in chosen.iter().enumerate() {
        stop::check()?;
        // One request a file takes a while, so it says how far it is.
        if number + 1 == chosen.len() || said.elapsed() >= Duration::from_secs(2) {
            progress(&format!("MalwareBazaar: {} of {}", number + 1, chosen.len()));
            said = Instant::now();
        }
        let sha256 = (item.size <= MAX_SIZE).then(|| source.read(item).ok()).flatten().map(|d| format!("{:x}", Sha256::digest(&d)));
        if let Some(hash) = &sha256 {
            if !answers.contains_key(hash) {
                // Three failures in a row mean the service or the key does not work; stop there.
                let answer = match failed_in_a_row < 3 {
                    true => lookup(hash).map_err(|e| {
                        failed_in_a_row += 1;
                        problem.get_or_insert_with(|| format!("{e:#}"));
                    }),
                    false => Err(()),
                };
                if answer.is_ok() {
                    failed_in_a_row = 0;
                }
                answers.insert(hash.clone(), answer.ok());
            }
        }
        files.push((item.path.clone(), sha256));
    }
    let unanswered = answers.values().filter(|a| a.is_none()).count();
    if !answers.is_empty() && unanswered == answers.len() {
        bail!("{}", problem.unwrap_or_default());
    }
    let mut rows: Vec<Vec<String>> = files
        .iter()
        .map(|(path, sha256)| {
            let sha256 = sha256.clone().unwrap_or_default();
            let report = answers.get(&sha256).cloned().flatten().unwrap_or_else(|| Report { result: "not asked".into(), ..Report::default() });
            let user = ingest::user_of_path(path).unwrap_or_default();
            vec![user, path.clone(), report.result, report.family, report.name, report.first_seen, report.tags, sha256]
        })
        .collect();
    rows.sort_by_key(|r| (["listed", "not asked", "not listed"].iter().position(|s| *s == r[2]), r[1].clone()));
    let columns = ["User", "path", "result", "family", "known_name", "first_seen", "tags", "sha256"];
    native::write_csv(&out.join("bazaar.csv"), &columns, &rows)?;
    let listed = rows.iter().filter(|r| r[2] == "listed").count();
    Ok(Asked { files: rows.len(), hashes: answers.len(), listed, unanswered, problem })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_read() {
        let body = r#"{"query_status":"ok","data":[{"signature":"Emotet","file_name":"a.exe","first_seen":"2020-01-01 00:00:00","tags":["exe","x"]}]}"#;
        let found = read(200, body).unwrap();
        assert_eq!((found.result.as_str(), found.family.as_str(), found.tags.as_str()), ("listed", "Emotet", "exe, x"));
        assert_eq!(read(200, r#"{"query_status":"hash_not_found"}"#).unwrap().result, "not listed");
        assert!(read(401, "").is_err() && read(200, r#"{"query_status":"illegal_hash"}"#).is_err());
    }
}
