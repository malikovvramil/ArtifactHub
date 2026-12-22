"""Evidence sources. Both kinds are read-only and yield the same file records."""
from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from app.core.ad1 import AD1

_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM\d|LPT\d)(\..*)?$", re.I)


@dataclass
class Item:
    path: str                       # relative to the volume root, "/"-separated
    size: int
    ref: object                     # AD1 entry or source Path
    created: str | None = None
    modified: str | None = None
    accessed: str | None = None
    record: str | None = None
    md5: str | None = None
    sha1: str | None = None


def safe_relpath(path: str) -> Path:
    """Turn an evidence path into a path that cannot leave the target folder."""
    parts = []
    for part in path.replace("\\", "/").split("/"):
        part = re.sub(r'[<>:"|?*\x00-\x1f]', "_", part).rstrip(" .")
        if not part:
            continue
        if _RESERVED.match(part):
            part = "_" + part
        parts.append(part[:150])
    return Path(*parts) if parts else Path("_unnamed")


def _ad1_time(value: str | None) -> str | None:
    try:
        return datetime.strptime(value, "%Y%m%dT%H%M%S.%f").isoformat(" ")
    except (TypeError, ValueError):
        return None


class AD1Source:
    kind = "ad1"

    def __init__(self, path: Path):
        self.image = AD1(path)

    def items(self):
        for entry in self.image.walk():
            if entry.is_dir:
                continue
            a = self.image.attributes(entry)
            rel = entry.path.split("/[root]/", 1)[-1]
            yield Item(rel, entry.size, entry, _ad1_time(a.get(0x8)), _ad1_time(a.get(0x9)),
                       _ad1_time(a.get(0x7)), a.get(0x3), a.get(0x5001), a.get(0x5002))

    def extract(self, item: Item, dest: Path) -> str:
        return self.image.extract(item.ref, dest)


class FolderSource:
    kind = "folder"

    def __init__(self, path: Path):
        self.root = path

    def items(self):
        def iso(t: float) -> str:
            return datetime.fromtimestamp(t, timezone.utc).replace(tzinfo=None).isoformat(" ")

        for base, dirs, files in os.walk(self.root):
            dirs[:] = [d for d in dirs if not Path(base, d).is_junction()]
            for name in files:
                path = Path(base, name)
                try:
                    st = path.stat()
                except OSError:
                    continue
                yield Item(path.relative_to(self.root).as_posix(), st.st_size, path,
                           iso(st.st_birthtime), iso(st.st_mtime), iso(st.st_atime))

    def extract(self, item: Item, dest: Path) -> str:
        from app.core.toolmgr import sha256
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(item.ref, dest)
        return sha256(dest)


def open_source(path: Path):
    if path.is_dir():
        return FolderSource(path)
    if path.suffix.lower() == ".ad1":
        return AD1Source(path)
    raise ValueError("evidence must be a folder or an .ad1 file")
