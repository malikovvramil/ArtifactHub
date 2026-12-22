"""Tool definitions: one YAML file per parser in app/tools."""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel

TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"


class Event(BaseModel):
    time: str                  # column holding the UTC time
    type: str                  # text, or {Column} placeholders
    path: str = ""             # column name
    user: str = ""             # column name
    description: str = ""      # text with {Column} placeholders


class Output(BaseModel):
    match: str                 # regex on the CSV file name
    table: str
    events: list[Event] = []


class Tool(BaseModel):
    id: str
    name: str
    exe: str
    wave: int = 1
    select: list[str]          # regexes on paths relative to the volume root
    also: list[str] = []       # extra files to extract (logs, companions)
    mode: str = "dir"          # "dir": run once over a folder; "file": once per file
    args: list[str]
    outputs: list[Output] = []


def load_all(folder: Path = TOOLS_DIR) -> list[Tool]:
    tools = [Tool(**yaml.safe_load(p.read_text(encoding="utf-8"))) for p in folder.glob("*.yaml")]
    return sorted(tools, key=lambda t: (t.wave, t.id))
