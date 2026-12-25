//! VirusTotal, only when the examiner asks. Here one SHA-256 per request and nothing else (ti.rs
//! asks about the other kinds of indicator); files are never uploaded. The examiner's own key is kept encrypted for their Windows account.
use crate::case::Case;
use crate::{stop, toolmgr, web};
use anyhow::{bail, Context, Result};
use duckdb::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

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
    /// What the engines together call it, for example "trojan.emotet". Often empty.
    pub threat: String,
    /// The engines that detect it, each as "Engine: what it calls it".
    pub found: Vec<String>,
}

fn cache_file() -> PathBuf {
    toolmgr::home().join("vt_cache.json")
}

fn is_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

pub const KEY: &str = "vt";

fn cache() -> HashMap<String, Report> {
    std::fs::read(cache_file()).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default()
}

/// Ask about one hash. Waits as long as the free limit needs; known answers are not asked again.
pub fn lookup(sha256: &str) -> Result<Report> {
    if !is_hex(sha256) {
        bail!("not a SHA-256 value");
    }
    let hash = sha256.to_ascii_lowercase();
    // Held over the look at the cache, so two callers do not ask about one hash twice.
    let mut last = turn();
    if let Some(found) = cache().remove(&hash) {
        return Ok(found);
    }
    let (status, body) = send(&mut last, &format!("files/{hash}"))?;
    let report = read(status, &body)?;
    // An unknown file may be known tomorrow, so only real answers are kept.
    if report.result != "unknown" {
        let mut all = cache();
        all.insert(hash, report.clone());
        std::fs::write(cache_file(), serde_json::to_vec(&all)?)?;
    }
    Ok(report)
}

/// When the last request went. One request at a time, so callers can not break the limit together.
fn turn() -> MutexGuard<'static, Option<Instant>> {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    LAST.lock().unwrap_or_else(|e| e.into_inner())
}

fn send(last: &mut Option<Instant>, path: &str) -> Result<(u16, String)> {
    let key = web::key(KEY)?;
    // "Cancel" or "Stop" ends the wait, and then nothing is sent.
    while last.is_some_and(|t| t.elapsed() < GAP) {
        stop::check()?;
        std::thread::sleep(Duration::from_millis(100));
    }
    stop::check()?;
    let config = format!("url = \"https://www.virustotal.com/api/v3/{path}\"\nheader = \"x-apikey: {key}\"\n");
    let answer = web::curl(&config).context("VirusTotal could not be reached");
    *last = Some(Instant::now());
    answer
}

/// One request under the API at the pace of a free key, for ti.rs.
pub(crate) fn request(path: &str) -> Result<(u16, String)> {
    send(&mut turn(), path)
}

fn read(status: u16, body: &str) -> Result<Report> {
    let empty = Report { result: "unknown".into(), detections: 0, engines: 0, name: String::new(), scanned: 0, threat: String::new(), found: Vec::new() };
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
        threat: file["popular_threat_classification"]["suggested_threat_label"].as_str().unwrap_or("").to_string(),
        found: named(&file["last_analysis_results"]),
    })
}

fn named(results: &serde_json::Value) -> Vec<String> {
    let Some(engines) = results.as_object() else { return Vec::new() };
    engines
        .iter()
        .filter(|(_, r)| matches!(r["category"].as_str(), Some("malicious" | "suspicious")))
        .map(|(engine, r)| {
            let name = r["result"].as_str().unwrap_or("detected");
            format!("{engine}: {}", name.chars().take(120).collect::<String>())
        })
        .collect()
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
    // A table from before the engine names were kept is started again.
    if has_table(case, "virustotal")? && case.db.prepare("SELECT threat FROM virustotal").is_err() {
        case.db.execute_batch("DROP TABLE virustotal")?;
    }
    case.db.execute_batch(
        "CREATE TABLE IF NOT EXISTS virustotal(path VARCHAR, result VARCHAR, detections VARCHAR, engines VARCHAR, \
         threat VARCHAR, detected_by VARCHAR, name VARCHAR, last_analysis VARCHAR, sha256 VARCHAR)",
    )?;
    case.db.execute("DELETE FROM virustotal WHERE upper(sha256) = upper(?)", params![sha256])?;
    let scanned = (report.scanned > 0).then_some(report.scanned);
    case.db.execute(
        "INSERT INTO virustotal SELECT path, ?, ?, ?, ?, ?, ?, \
         coalesce(strftime(make_timestamp(CAST(? AS BIGINT) * 1000000), '%Y-%m-%d %H:%M:%S'), ''), sha256 \
         FROM file_hashes WHERE upper(sha256) = upper(?)",
        params![report.result, report.detections.to_string(), report.engines.to_string(), report.threat,
            report.found.join("; "), report.name, scanned, sha256],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_read_and_the_key_is_sealed() {
        let body = r#"{"data":{"attributes":{"meaningful_name":"a.exe","last_analysis_date":1700000000,
            "last_analysis_stats":{"malicious":3,"suspicious":1,"undetected":60,"harmless":0},
            "popular_threat_classification":{"suggested_threat_label":"trojan.x"},
            "last_analysis_results":{"B":{"category":"malicious","result":"Trojan.X"},"A":{"category":"suspicious","result":null},
            "C":{"category":"undetected","result":null}}}}}"#;
        let found = read(200, body).unwrap();
        assert_eq!((found.result.as_str(), found.detections, found.engines), ("detected", 4, 64));
        assert_eq!((found.threat.as_str(), found.found.clone()), ("trojan.x", vec!["A: detected".to_string(), "B: Trojan.X".to_string()]));
        assert_eq!(read(200, "{}").unwrap().result, "unknown");
        assert_eq!(read(404, "").unwrap().result, "unknown");
        assert!(read(429, "").is_err() && read(401, "").is_err());
        let sealed = web::protect(b"secret", false).unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        assert_eq!(web::protect(&sealed, true).unwrap(), b"secret");
        assert!(web::save_key("test", "short").is_err() && web::save_key("test", "abc\"\nurl = x").is_err());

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
