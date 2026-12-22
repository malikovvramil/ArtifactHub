//! VirusTotal, only when the examiner asks. One SHA-256 per request and nothing else; files are
//! never uploaded. The examiner's own key is kept encrypted for their Windows account.
use crate::case::Case;
use crate::toolmgr;
use anyhow::{bail, Context, Result};
use duckdb::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};

/// A free key allows four requests a minute.
const GAP: Duration = Duration::from_millis(15_500);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// "detected", "not detected" or "unknown" (VirusTotal has never seen the file).
    pub result: String,
    pub detections: u32,
    pub engines: u32,
    pub name: String,
    /// When VirusTotal last scanned it, in seconds since 1970.
    pub scanned: i64,
}

fn key_file() -> PathBuf {
    toolmgr::home().join("vt.key")
}

fn cache_file() -> PathBuf {
    toolmgr::home().join("vt_cache.json")
}

fn is_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Encrypt or decrypt with the Windows account's own key (DPAPI).
fn protect(data: &[u8], open: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    // SAFETY: the input outlives the call; the output is copied and then freed as documented.
    unsafe {
        let done = if open {
            CryptUnprotectData(&input, null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptProtectData(&input, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        };
        if done == 0 {
            bail!("Windows could not {} the key", if open { "read" } else { "protect" });
        }
        let copy = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        Ok(copy)
    }
}

pub fn has_key() -> bool {
    key_file().is_file()
}

pub fn save_key(key: &str) -> Result<()> {
    let key = key.trim();
    if !is_hex(key) {
        bail!("a VirusTotal key is 64 letters and digits");
    }
    std::fs::write(key_file(), protect(key.as_bytes(), false)?)?;
    Ok(())
}

pub fn forget_key() -> Result<()> {
    if has_key() {
        std::fs::remove_file(key_file())?;
    }
    Ok(())
}

fn key() -> Result<String> {
    let sealed = std::fs::read(key_file()).context("enter your VirusTotal key first")?;
    Ok(String::from_utf8(protect(&sealed, true)?)?)
}

fn cache() -> HashMap<String, Report> {
    std::fs::read(cache_file()).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default()
}

/// The SHA-256 of a file on disk.
pub fn sha256(file: &std::path::Path) -> Result<String> {
    let mut hash = Sha256::new();
    std::io::copy(&mut std::fs::File::open(file)?, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

/// Ask about one hash. Waits as long as the free limit needs; known answers are not asked again.
pub fn lookup(sha256: &str) -> Result<Report> {
    if !is_hex(sha256) {
        bail!("not a SHA-256 value");
    }
    let hash = sha256.to_ascii_lowercase();
    // One request at a time, so two callers can not break the limit together.
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(found) = cache().remove(&hash) {
        return Ok(found);
    }
    let key = key()?;
    if let Some(wait) = last.and_then(|t| GAP.checked_sub(t.elapsed())) {
        std::thread::sleep(wait);
    }
    let answer = ask(&hash, &key);
    *last = Some(Instant::now());
    let (status, body) = answer?;
    let report = read(status, &body)?;
    // An unknown file may be known tomorrow, so only real answers are kept.
    if report.result != "unknown" {
        let mut all = cache();
        all.insert(hash, report.clone());
        std::fs::write(cache_file(), serde_json::to_vec(&all)?)?;
    }
    Ok(report)
}

/// The key goes to curl on standard input: a command line can be read by other programs.
fn ask(hash: &str, key: &str) -> Result<(u16, String)> {
    let windows = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    let mut command = Command::new(windows.join("System32").join("curl.exe"));
    command.args(["--silent", "--show-error", "--proto", "=https", "--max-time", "30", "--write-out", "\n%{http_code}", "--config", "-"]);
    let mut child = toolmgr::hidden(&mut command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("curl could not be started")?;
    let config = format!("url = \"https://www.virustotal.com/api/v3/files/{hash}\"\nheader = \"x-apikey: {key}\"\n");
    child.stdin.take().context("no input pipe")?.write_all(config.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("VirusTotal could not be reached: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, status) = text.rsplit_once('\n').context("no status in the answer")?;
    Ok((status.trim().parse()?, body.to_string()))
}

fn read(status: u16, body: &str) -> Result<Report> {
    let empty = Report { result: "unknown".into(), detections: 0, engines: 0, name: String::new(), scanned: 0 };
    match status {
        200 => {}
        404 => return Ok(empty),
        401 | 403 => bail!("VirusTotal did not accept the key"),
        429 => bail!("the key's request limit is used up; try again later"),
        _ => bail!("VirusTotal answered with status {status}"),
    }
    let json: serde_json::Value = serde_json::from_str(body).context("the answer could not be read")?;
    let file = &json["data"]["attributes"];
    let count = |name: &str| file["last_analysis_stats"][name].as_u64().unwrap_or(0) as u32;
    let detections = count("malicious") + count("suspicious");
    let engines = detections + count("undetected") + count("harmless");
    Ok(Report {
        // No engine having looked is not a clean result.
        result: match (detections, engines) {
            (0, 0) => "unknown",
            (0, _) => "not detected",
            _ => "detected",
        }
        .into(),
        detections,
        engines,
        name: file["meaningful_name"].as_str().unwrap_or("").to_string(),
        scanned: file["last_analysis_date"].as_i64().unwrap_or(0),
    })
}

fn has_table(case: &Case, name: &str) -> Result<bool> {
    Ok(crate::ingest::tool_tables(case)?.iter().any(|t| t == name))
}

/// Files without a valid signature that have not been asked about, one per hash.
pub fn pending(case: &Case) -> Result<Vec<(String, String)>> {
    if !has_table(case, "file_hashes")? {
        bail!("run \"Signatures and known hashes\" first");
    }
    let asked = if has_table(case, "virustotal")? { "AND sha256 NOT IN (SELECT sha256 FROM virustotal)" } else { "" };
    let sql = format!(
        "SELECT min(path), sha256 FROM file_hashes WHERE coalesce(sha256, '') <> '' \
         AND signature NOT IN ('valid', 'valid (catalog)') {asked} GROUP BY sha256 ORDER BY 1"
    );
    let mut stmt = case.db.prepare(&sql)?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Put an answer in the case, against every file there with that hash.
pub fn record(case: &Case, sha256: &str, report: &Report) -> Result<()> {
    if !has_table(case, "file_hashes")? {
        return Ok(());
    }
    case.db.execute_batch(
        "CREATE TABLE IF NOT EXISTS virustotal(path VARCHAR, result VARCHAR, detections VARCHAR, engines VARCHAR, \
         name VARCHAR, last_analysis VARCHAR, sha256 VARCHAR)",
    )?;
    case.db.execute("DELETE FROM virustotal WHERE upper(sha256) = upper(?)", params![sha256])?;
    let scanned = (report.scanned > 0).then_some(report.scanned);
    case.db.execute(
        "INSERT INTO virustotal SELECT path, ?, ?, ?, ?, \
         coalesce(strftime(make_timestamp(CAST(? AS BIGINT) * 1000000), '%Y-%m-%d %H:%M:%S'), ''), sha256 \
         FROM file_hashes WHERE upper(sha256) = upper(?)",
        params![report.result, report.detections.to_string(), report.engines.to_string(), report.name, scanned, sha256],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_read_and_the_key_is_sealed() {
        let body = r#"{"data":{"attributes":{"meaningful_name":"a.exe","last_analysis_date":1700000000,
            "last_analysis_stats":{"malicious":3,"suspicious":1,"undetected":60,"harmless":0}}}}"#;
        let found = read(200, body).unwrap();
        assert_eq!((found.result.as_str(), found.detections, found.engines), ("detected", 4, 64));
        assert_eq!(read(200, "{}").unwrap().result, "unknown");
        assert_eq!(read(404, "").unwrap().result, "unknown");
        assert!(read(429, "").is_err() && read(401, "").is_err());
        let sealed = protect(b"secret", false).unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        assert_eq!(protect(&sealed, true).unwrap(), b"secret");

        let dir = std::env::temp_dir().join(format!("ah-vt-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        assert!(pending(&case).is_err());
        let (a, b) = ("A".repeat(64), "B".repeat(64));
        case.db.execute_batch(&format!(
            "CREATE TABLE file_hashes(path VARCHAR, signature VARCHAR, sha256 VARCHAR);
             INSERT INTO file_hashes VALUES ('x.exe', 'no signature found', '{a}'), ('y.exe', 'no signature found', '{a}'),
             ('z.exe', 'valid', '{b}');"
        )).unwrap();
        assert_eq!(pending(&case).unwrap(), vec![("x.exe".to_string(), a.clone())]);
        record(&case, &a, &found).unwrap();
        assert!(pending(&case).unwrap().is_empty());
        let rows: i64 = case.db.query_row("SELECT count(*) FROM virustotal WHERE last_analysis LIKE '2023-11-14%'", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 2);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
