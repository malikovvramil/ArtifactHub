"""Scan evidence, extract what the selected tools need, run them, ingest the CSVs."""
from __future__ import annotations

import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from app.core import ingest, toolmgr
from app.core.case import Case, check_location
from app.core.definitions import Tool, load_all
from app.core.evidence import Item, open_source, safe_relpath

Progress = Callable[[str], None]


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def matches(patterns: list[str], path: str) -> bool:
    return any(re.search(p, path, re.I) for p in patterns)


def scan(case: Case, evidence: Path, progress: Progress = print) -> list[Item]:
    check_location(case.folder, evidence)
    progress("Reading evidence file list")
    source = open_source(evidence)
    items = list(source.items())
    case.set("evidence", str(evidence))
    case.db.execute("DELETE FROM files")
    ingest.insert_rows(case, "files", [
        (i.path, i.path.rsplit("/", 1)[-1], i.size, i.created, i.modified, i.accessed, i.record, i.md5, i.sha1)
        for i in items])
    progress(f"{len(items)} files listed")
    return items


def inventory(items: list[Item], tools: list[Tool]) -> dict[str, int]:
    return {t.id: sum(matches(t.select, i.path) for i in items) for t in tools}


def run(case: Case, evidence: Path, tool_ids: list[str] | None = None, progress: Progress = print) -> None:
    tools = [t for t in load_all() if tool_ids is None or t.id in tool_ids]
    items = scan(case, evidence, progress)
    status = toolmgr.resolve([t.exe for t in tools])
    source = open_source(evidence)
    done: dict[str, str] = {}
    for tool in tools:
        selected = [i for i in items if matches(tool.select, i.path)]
        if not selected:
            progress(f"{tool.name}: no matching artifacts")
            continue
        info = status.get(tool.exe)
        if not info or not info["signed"]:
            _record(case, tool, "", "", "missing tool" if not info else "bad signature", None, now(), "")
            progress(f"{tool.name}: {'not found' if not info else 'signature check failed'}, skipped")
            continue
        root = case.folder / "extracted" / tool.id
        progress(f"{tool.name}: extracting artifacts")
        for item in items:
            if matches(tool.select + tool.also, item.path):
                _extract(case, source, item, root / safe_relpath(item.path), done)
        targets = [root] if tool.mode == "dir" else [root / safe_relpath(i.path) for i in selected]
        for number, target in enumerate(targets, 1):
            progress(f"{tool.name}: running ({number}/{len(targets)})")
            try:
                _run_one(case, tool, info, root, target, number)
            except Exception as exc:  # one failed tool never stops the run
                progress(f"{tool.name}: failed: {exc}")
    progress("Building timeline")
    ingest.build_events(case, load_all())
    progress("Done")


def _extract(case: Case, source, item: Item, dest: Path, done: dict) -> None:
    error, digest = None, None
    try:
        digest = source.extract(item, dest)
    except Exception as exc:  # e.g. quarantined by antivirus or corrupt chunk
        error = str(exc)
    case.db.execute("INSERT INTO extracted VALUES (?, ?, ?, ?)", [item.path, str(dest), digest, error])


def _record(case, tool, sha, command, status, code, started, log) -> str:
    job_id = f"{tool.id}-{case.db.execute('SELECT count(*) FROM jobs').fetchone()[0] + 1}"
    case.db.execute("INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [job_id, tool.id, sha, command, status, code, started, now(), log])
    return job_id


def _run_one(case: Case, tool: Tool, info: dict, root: Path, target: Path, number: int) -> None:
    out = case.folder / "output" / tool.id / str(number)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.csv"):
        old.unlink()
    exe = Path(info["path"])
    values = {"input": str(target), "out": str(out), "root": str(root), "tooldir": str(exe.parent)}
    command = [str(exe)]
    for arg in tool.args:
        for key, value in values.items():
            arg = arg.replace("{" + key + "}", value)
        command.append(arg)
    log = out / "tool.log"
    started = now()
    with open(log, "wb") as handle:
        code = subprocess.run(command, stdout=handle, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                              cwd=out, creationflags=toolmgr.NO_WINDOW, timeout=3600).returncode
    csvs = sorted(out.rglob("*.csv"))
    status = "failed" if code else ("ok" if csvs else "no output")
    job = _record(case, tool, info["sha256"], subprocess.list2cmdline(command), status, code, started, str(log))
    for csv in csvs:
        ingest.load_csv(case, job, tool, csv)
