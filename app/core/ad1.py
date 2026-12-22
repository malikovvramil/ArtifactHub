"""Reader for AccessData AD1 logical images (read-only, stdlib only).

Format knowledge and structure adapted from ad1-viewer (MIT),
Copyright (c) 2026 Animesh Roy, https://github.com/anir0y/ad1-viewer
"""
from __future__ import annotations

import hashlib
import mmap
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

BASE = 0x200
_CHUNK_WINDOW = 0x12000
_MAX_NODES = 5_000_000


class AD1Error(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    path: str          # "/"-separated, relative to the image root
    is_dir: bool
    size: int
    meta_rel: int
    chunk_rel: int


class AD1:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        if self.path.with_suffix(".ad2").exists():
            raise AD1Error("split AD1 images (.ad2, ...) are not supported yet")
        self._f = open(self.path, "rb")
        try:
            self._mm = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
            if self._mm[0:15] != b"ADSEGMENTEDFILE":
                raise AD1Error("not an AD1 file, or it is encrypted")
            if self._u64(0x28) != BASE or self._mm[BASE:BASE + 14] != b"ADLOGICALIMAGE":
                raise AD1Error("unexpected logical image header")
        except BaseException:
            self._f.close()
            raise

    def _u32(self, off: int) -> int:
        return struct.unpack_from("<I", self._mm, off)[0]

    def _u64(self, off: int) -> int:
        return struct.unpack_from("<Q", self._mm, off)[0]

    def walk(self) -> Iterator[Entry]:
        """Yield every file and folder. Iterative, safe on corrupt links."""
        first = self._u32(BASE + 0x24)
        stack = [(BASE + first, "")] if first else []
        seen: set[int] = set()
        end = len(self._mm)
        while stack:
            off, parent = stack.pop()
            if off + 0x30 > end or off in seen:
                continue
            seen.add(off)
            if len(seen) > _MAX_NODES:
                raise AD1Error("too many objects (corrupt image?)")
            nxt, child, meta, chunk, size = struct.unpack_from("<5Q", self._mm, off)
            name_len = self._u32(off + 0x2C)
            name = self._mm[off + 0x30: off + 0x30 + name_len].decode("utf-8", "replace")
            path = f"{parent}/{name}" if parent else name
            if nxt:
                stack.append((BASE + nxt, parent))
            if child:
                stack.append((BASE + child, path))
            entry = Entry(path, bool(child), size, meta, chunk)
            yield entry

    def attributes(self, entry: Entry) -> dict[int, str]:
        attrs: dict[int, str] = {}
        off = BASE + entry.meta_rel if entry.meta_rel else 0
        seen: set[int] = set()
        while off and off + 20 <= len(self._mm) and off not in seen:
            seen.add(off)
            nxt = self._u64(off)
            key, length = self._u32(off + 0x0C), self._u32(off + 0x10)
            if length > 1 << 20:
                break
            attrs[key] = self._mm[off + 20: off + 20 + length].decode("utf-8", "replace")
            off = BASE + nxt if nxt else 0
        return attrs

    def chunks(self, entry: Entry) -> Iterator[bytes]:
        if entry.is_dir or not entry.chunk_rel:
            return
        desc = BASE + entry.chunk_rel
        for i in range(self._u64(desc)):
            start = BASE + self._u64(desc + 8 + i * 8)
            yield zlib.decompressobj().decompress(self._mm[start:start + _CHUNK_WINDOW])

    def extract(self, entry: Entry, dest: Path) -> str:
        """Write one file to dest and return its SHA-256."""
        digest = hashlib.sha256()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "wb") as out:
            for chunk in self.chunks(entry):
                digest.update(chunk)
                out.write(chunk)
        return digest.hexdigest()

    def close(self) -> None:
        self._mm.close()
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
