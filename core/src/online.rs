//! The one check that goes online, and only when the examiner asks for it: SHA-1 hashes of the
//! evidence programs are sent to CIRCL hashlookup. No names, paths or file contents are sent.
use crate::evidence::{Item, Source};
use crate::{ingest, native, stop, toolmgr};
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
        stop::check()?;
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
        stop::check()?;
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
            let (answer, known) = match found.get(&sha1) {
                Some(known) => ("listed", known.clone()),
                None if sha1.is_empty() || unanswered.contains(sha1.as_str()) => ("not asked", Known::default()),
                None => ("not listed", Known::default()),
            };
            let user = ingest::user_of_path(path).unwrap_or_default();
            vec![user, path.clone(), answer.into(), known.malware, known.name, known.origin, sha1]
        })
        .collect();
    // What CIRCL also saw among malware samples comes first, then what it does not know.
    rows.sort_by_key(|r| (r[3].is_empty(), ["not listed", "not asked", "listed"].iter().position(|s| *s == r[2]), r[1].clone()));
    let columns = ["User", "path", "circl", "in_malware_collection", "known_name", "listed_by", "sha1"];
    native::write_csv(&out.join("online.csv"), &columns, &rows)?;
    let listed = rows.iter().filter(|r| r[2] == "listed").count();
    Ok(Asked { files: rows.len(), hashes: hashes.len(), listed, unanswered: unanswered.len(), problem })
}

/// One request through the curl that ships with Windows; the hashes go in on standard input.
fn ask(hashes: &[&str]) -> Result<String> {
    crate::settings::ensure_online()?;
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

#[derive(Clone, Default)]
struct Known {
    name: String,
    origin: String,
    /// The malware sample collection that holds the same file. Not a verdict: ordinary files get
    /// uploaded to them too.
    malware: String,
}

/// SHA-1 (upper case) to what CIRCL says about it. Unknown hashes are left out of the answer.
fn listed(body: &str) -> Result<HashMap<String, Known>> {
    let entries: Vec<serde_json::Value> = serde_json::from_str(body).context("the answer is not a list")?;
    let mut found = HashMap::new();
    for entry in entries {
        let text = |key: &str| entry.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let sha1 = text("SHA-1").to_ascii_uppercase();
        // Some entries carry no file name or database, only other hashes or a malware list.
        let says_something = entry.as_object().is_some_and(|o| o.keys().any(|k| k != "SHA-1" && k != "message" && k != "query"));
        if !sha1.is_empty() && says_something {
            let origin = [text("db"), text("source")].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
            found.insert(sha1, Known { name: text("FileName"), origin, malware: text("KnownMalicious") });
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_matches_count() {
        let body = r#"[{"SHA-1":"aa11","FileName":"zoom.exe","db":"nsrl_modern"},{"SHA-1":"BB22"},{"message":"Non existing SHA1"},
            {"SHA-1":"CC33","MD5":"x","KnownMalicious":"malshare.com"}]"#;
        let found = listed(body).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!((found["AA11"].name.as_str(), found["AA11"].origin.as_str()), ("zoom.exe", "nsrl_modern"));
        assert_eq!(found["CC33"].malware, "malshare.com");
        assert!(listed("<html>").is_err());
    }
}
