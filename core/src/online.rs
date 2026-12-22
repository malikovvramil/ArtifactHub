//! The one check that goes online, and only when the examiner asks for it: SHA-1 hashes of the
//! evidence programs are sent to CIRCL hashlookup. No names, paths or file contents are sent.
use crate::evidence::{Item, Source};
use crate::{ingest, native, toolmgr};
use anyhow::{bail, Context, Result};
use sha1::{Digest, Sha1};
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const URL: &str = "https://hashlookup.circl.lu/bulk/sha1";
const BATCH: usize = 100;
const MAX_SIZE: u64 = 512 * 1024 * 1024;

pub struct Asked {
    pub files: usize,
    pub hashes: usize,
    pub listed: usize,
    /// Hashes no answer came back for, and the first reason.
    pub unanswered: usize,
    pub problem: Option<String>,
}

/// Look up every chosen file and write `online.csv`.
pub fn check(source: &Source, items: &[&Item], out: &Path) -> Result<Asked> {
    std::fs::create_dir_all(out)?;
    let mut files = Vec::new();
    for item in items {
        if item.size == 0 || item.path.ends_with(".FileSlack") {
            continue;
        }
        let sha1 = (item.size <= MAX_SIZE).then(|| source.read(item).ok()).flatten().map(|d| format!("{:X}", Sha1::digest(&d)));
        files.push((item.path.clone(), sha1));
    }
    let hashes: BTreeSet<&str> = files.iter().filter_map(|f| f.1.as_deref()).collect();
    let hashes: Vec<&str> = hashes.into_iter().collect();
    let mut found = HashMap::new();
    let mut unanswered = std::collections::HashSet::new();
    let mut problem = None;
    let mut failed_in_a_row = 0;
    for batch in hashes.chunks(BATCH) {
        // Three failures mean the service is not reachable; the rest is not tried.
        let answer = if failed_in_a_row < 3 { ask(batch).and_then(|body| listed(&body)) } else { Err(anyhow::anyhow!("not reachable")) };
        match answer {
            Ok(names) => {
                failed_in_a_row = 0;
                found.extend(names);
            }
            Err(e) => {
                failed_in_a_row += 1;
                unanswered.extend(batch.iter().copied());
                problem.get_or_insert_with(|| format!("{e:#}"));
            }
        }
    }
    if !hashes.is_empty() && unanswered.len() == hashes.len() {
        bail!("CIRCL did not answer: {}", problem.unwrap_or_default());
    }
    let mut rows: Vec<Vec<String>> = files
        .iter()
        .map(|(path, sha1)| {
            let sha1 = sha1.clone().unwrap_or_default();
            let (answer, name, origin) = match found.get(&sha1) {
                Some((name, origin)) => ("listed", name.clone(), origin.clone()),
                None if sha1.is_empty() || unanswered.contains(sha1.as_str()) => ("not asked", String::new(), String::new()),
                None => ("not listed", String::new(), String::new()),
            };
            vec![ingest::user_of_path(path).unwrap_or_default(), path.clone(), answer.into(), name, origin, sha1]
        })
        .collect();
    rows.sort_by_key(|r| (["not listed", "not asked", "listed"].iter().position(|s| *s == r[2]), r[1].clone()));
    let columns = ["User", "path", "circl", "known_name", "listed_by", "sha1"];
    native::write_csv(&out.join("online.csv"), &columns, &rows)?;
    let listed = rows.iter().filter(|r| r[2] == "listed").count();
    Ok(Asked { files: rows.len(), hashes: hashes.len(), listed, unanswered: unanswered.len(), problem })
}

/// One request through the curl that ships with Windows; the hashes go in on standard input.
fn ask(hashes: &[&str]) -> Result<String> {
    let curl = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    let mut command = Command::new(curl.join("System32").join("curl.exe"));
    command.args(["--silent", "--show-error", "--fail", "--proto", "=https", "--max-time", "60"]);
    command.args(["--header", "Content-Type: application/json", "--data-binary", "@-", URL]);
    let mut child = toolmgr::hidden(&mut command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("curl could not be started")?;
    let body = serde_json::json!({ "hashes": hashes }).to_string();
    child.stdin.take().context("no input pipe")?.write_all(body.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// SHA-1 (upper case) to the file name and the database that lists it.
fn listed(body: &str) -> Result<HashMap<String, (String, String)>> {
    let entries: Vec<serde_json::Value> = serde_json::from_str(body).context("the answer is not a list")?;
    let mut found = HashMap::new();
    for entry in entries {
        let text = |key: &str| entry.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let sha1 = text("SHA-1").to_ascii_uppercase();
        let (name, origin) = (text("FileName"), [text("db"), text("source")].into_iter().find(|s| !s.is_empty()).unwrap_or_default());
        // An entry that only echoes the hash says nothing about it.
        if !sha1.is_empty() && !(name.is_empty() && origin.is_empty()) {
            found.insert(sha1, (name, origin));
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_matches_count() {
        let body = r#"[{"SHA-1":"aa11","FileName":"zoom.exe","db":"nsrl_modern"},{"SHA-1":"BB22"},{"message":"Non existing SHA1"}]"#;
        let found = listed(body).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found["AA11"], ("zoom.exe".to_string(), "nsrl_modern".to_string()));
        assert!(listed("<html>").is_err());
    }
}
