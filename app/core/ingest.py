"""Load tool CSVs into DuckDB and turn mapped columns into timeline events."""
from __future__ import annotations

import csv as csvlib
import os
import re
import tempfile
from pathlib import Path

from app.core.case import Case
from app.core.definitions import Tool
from app.core.toolmgr import sha256


def quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def insert_rows(case: Case, table: str, rows: list[tuple]) -> None:
    """Bulk insert through a temporary CSV (much faster than executemany)."""
    if not rows:
        return
    handle, name = tempfile.mkstemp(suffix=".csv", dir=case.folder)
    with os.fdopen(handle, "w", encoding="utf-8", newline="") as f:
        csvlib.writer(f).writerows(rows)
    path = name.replace("'", "''")
    case.db.execute(f"COPY {quote(table)} FROM '{path}' (HEADER false, DELIMITER ',', QUOTE '\"', ESCAPE '\"')")
    os.unlink(name)


def table_name(tool: Tool, csv: Path) -> str:
    for output in tool.outputs:
        if re.search(output.match, csv.name, re.I):
            return output.table
    stem = re.sub(r"^\d{14}_", "", csv.stem)          # tools prefix a run time stamp
    stem = re.sub(r"\W+", "_", stem).strip("_").lower()
    return stem if stem.startswith(tool.id) else f"{tool.id}_{stem}"


def load_csv(case: Case, job_id: str, tool: Tool, csv: Path) -> None:
    table = table_name(tool, csv)
    read = ("SELECT * FROM read_csv(?, header=true, all_varchar=true, delim=',', quote='\"', escape='\"',"
            " null_padding=true, strict_mode=false, max_line_size=33554432, parallel=false)")
    exists = case.db.execute("SELECT 1 FROM information_schema.tables WHERE table_name = ?", [table]).fetchone()
    if exists:
        case.db.execute(f"INSERT INTO {quote(table)} BY NAME {read}", [str(csv)])
    else:
        case.db.execute(f"CREATE TABLE {quote(table)} AS {read}", [str(csv)])
    rows = case.db.execute(f"SELECT count(*) FROM ({read})", [str(csv)]).fetchone()[0]
    case.db.execute("INSERT INTO outputs VALUES (?, ?, ?, ?, ?)", [job_id, str(csv), sha256(csv), table, rows])


def _text(template: str, columns: set[str]) -> tuple[str, list[str]]:
    """'Run {Name}' -> SQL concatenation; unknown columns become empty."""
    parts, params = [], []
    for i, piece in enumerate(re.split(r"\{([^}]+)\}", template)):
        if i % 2:
            parts.append(f"coalesce({quote(piece)}, '')" if piece in columns else "''")
        elif piece:
            parts.append("?")
            params.append(piece)
    return " || ".join(parts) or "''", params


def build_events(case: Case, tools: list[Tool]) -> None:
    case.db.execute("DELETE FROM events")
    case.db.execute("CREATE OR REPLACE SEQUENCE event_id")
    for tool in tools:
        for output in tool.outputs:
            columns = {r[0] for r in case.db.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name = ?", [output.table]).fetchall()}
            for event in output.events:
                if event.time not in columns:
                    continue
                kind, p1 = _text(event.type, columns)
                desc, p2 = _text(event.description, columns)
                col = lambda name: quote(name) if name in columns else "NULL"
                case.db.execute(
                    f"INSERT INTO events SELECT nextval('event_id'), ts, {kind}, ?, {col(event.user)},"
                    f" {col(event.path)}, {desc}, ?, rowid FROM (SELECT rowid,"
                    f" try_cast({quote(event.time)} AS TIMESTAMP) AS ts, * FROM {quote(output.table)})"
                    f" WHERE ts IS NOT NULL AND ts > TIMESTAMP '1980-01-01'",
                    p1 + [tool.name] + p2 + [output.table])
