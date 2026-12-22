"""A case is a folder holding case.duckdb, extracted artifacts and tool output."""
from __future__ import annotations

from pathlib import Path

import duckdb

SCHEMA = """
CREATE TABLE IF NOT EXISTS info(key VARCHAR PRIMARY KEY, value VARCHAR);
CREATE TABLE IF NOT EXISTS files(path VARCHAR, name VARCHAR, size BIGINT, created TIMESTAMP,
  modified TIMESTAMP, accessed TIMESTAMP, record VARCHAR, md5 VARCHAR, sha1 VARCHAR);
CREATE TABLE IF NOT EXISTS extracted(source_path VARCHAR, local_path VARCHAR, sha256 VARCHAR, error VARCHAR);
CREATE TABLE IF NOT EXISTS jobs(id VARCHAR, tool VARCHAR, exe_sha256 VARCHAR, command VARCHAR,
  status VARCHAR, exit_code INTEGER, started TIMESTAMP, finished TIMESTAMP, log_path VARCHAR);
CREATE TABLE IF NOT EXISTS outputs(job_id VARCHAR, path VARCHAR, sha256 VARCHAR, table_name VARCHAR, rows BIGINT);
CREATE TABLE IF NOT EXISTS events(id BIGINT, ts_utc TIMESTAMP, event_type VARCHAR, artifact VARCHAR,
  user_name VARCHAR, path VARCHAR, description VARCHAR, source_table VARCHAR, source_row BIGINT);
CREATE TABLE IF NOT EXISTS tags(event_id BIGINT PRIMARY KEY, tag VARCHAR, note VARCHAR, created_at TIMESTAMP);
"""


class Case:
    def __init__(self, folder: Path):
        self.folder = Path(folder).resolve()
        self.folder.mkdir(parents=True, exist_ok=True)
        self.db = duckdb.connect(str(self.folder / "case.duckdb"))
        self.db.execute(SCHEMA)

    def set(self, key: str, value: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO info VALUES (?, ?)", [key, value])

    def info(self) -> dict[str, str]:
        return dict(self.db.execute("SELECT key, value FROM info").fetchall())

    def close(self) -> None:
        self.db.close()


def check_location(case_folder: Path, evidence: Path) -> None:
    case_folder, evidence = case_folder.resolve(), evidence.resolve()
    root = evidence if evidence.is_dir() else evidence.parent
    if case_folder == root or root in case_folder.parents:
        raise ValueError("the case folder must not be inside the evidence folder")
