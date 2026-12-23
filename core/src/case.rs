//! A case is a folder holding case.duckdb, extracted artifacts and tool output.
use anyhow::{bail, Result};
use duckdb::{params, Connection};
use std::path::{Path, PathBuf};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS info(key VARCHAR PRIMARY KEY, value VARCHAR);
CREATE TABLE IF NOT EXISTS files(path VARCHAR, name VARCHAR, size BIGINT, created TIMESTAMP,
  modified TIMESTAMP, accessed TIMESTAMP, record VARCHAR, md5 VARCHAR, sha1 VARCHAR);
CREATE TABLE IF NOT EXISTS extracted(source_path VARCHAR, local_path VARCHAR, sha256 VARCHAR,
  md5_ok BOOLEAN, error VARCHAR);
CREATE TABLE IF NOT EXISTS jobs(id VARCHAR, tool VARCHAR, exe_sha256 VARCHAR, command VARCHAR,
  status VARCHAR, exit_code INTEGER, started TIMESTAMP, finished TIMESTAMP, log_path VARCHAR);
CREATE TABLE IF NOT EXISTS outputs(job_id VARCHAR, path VARCHAR, sha256 VARCHAR, table_name VARCHAR, rows BIGINT);
CREATE TABLE IF NOT EXISTS events(id BIGINT, ts_utc TIMESTAMP, event_type VARCHAR, artifact VARCHAR,
  user_name VARCHAR, path VARCHAR, description VARCHAR, source_table VARCHAR, source_row BIGINT);
CREATE TABLE IF NOT EXISTS tags(event_id BIGINT PRIMARY KEY, tag VARCHAR, note VARCHAR, created_at TIMESTAMP);
";

pub struct Case {
    pub folder: PathBuf,
    pub db: Connection,
}

impl Case {
    pub fn open(folder: &Path) -> Result<Case> {
        std::fs::create_dir_all(folder)?;
        let folder = std::path::absolute(folder)?;
        let db = Connection::open(folder.join("case.duckdb"))?;
        db.execute_batch(SCHEMA)?;
        Ok(Case { folder, db })
    }

    /// Whether the folder already holds a case; `open` makes one where there is none.
    pub fn exists(folder: &Path) -> bool {
        folder.join("case.duckdb").is_file()
    }

    /// A second connection to the same case, for reading while a job writes through the first.
    pub fn another(&self) -> Result<Case> {
        Ok(Case { folder: self.folder.clone(), db: self.db.try_clone()? })
    }

    pub fn set(&self, key: &str, value: &str) -> Result<()> {
        self.db.execute("INSERT OR REPLACE INTO info VALUES (?, ?)", params![key, value])?;
        Ok(())
    }
}

pub fn check_location(case_folder: &Path, evidence: &Path) -> Result<()> {
    let case_folder = case_folder.canonicalize()?;
    let evidence = evidence.canonicalize()?;
    let root = if evidence.is_dir() { evidence.as_path() } else { evidence.parent().unwrap_or(&evidence) };
    if case_folder.starts_with(root) {
        bail!("the case folder must not be inside the evidence folder");
    }
    Ok(())
}
