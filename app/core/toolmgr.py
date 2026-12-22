"""Find the EZ tools, verify their signatures and record what was used."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SEARCH_DIRS = [ROOT / "tools", Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "chocolatey" / "lib"]
LOCK = ROOT / "tools" / "tools.lock.json"
SIGNER = "CN=ZimTech LLC"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def find(exe_names: list[str], search_dirs: list[Path] | None = None) -> dict[str, Path]:
    """First match wins; our own tools folder is searched before Chocolatey."""
    wanted = {n.lower(): n for n in exe_names}
    found: dict[str, Path] = {}
    for base in search_dirs or SEARCH_DIRS:
        if not base.is_dir():
            continue
        for path in base.rglob("*.exe"):
            name = wanted.get(path.name.lower())
            if name and name not in found:
                found[name] = path
    return found


def signatures(paths: list[Path]) -> dict[str, bool]:
    """True when the Authenticode signature is valid and from the expected signer."""
    if not paths:
        return {}
    script = (
        "$input | ForEach-Object { $s = Get-AuthenticodeSignature -LiteralPath $_;"
        " [pscustomobject]@{p=$_; ok=($s.Status -eq 'Valid' -and"
        f" $s.SignerCertificate.Subject.StartsWith('{SIGNER},'))}} }} | ConvertTo-Json -Compress"
    )
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    out = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        input="\n".join(map(str, paths)), capture_output=True, text=True,
        env=env, creationflags=NO_WINDOW, check=True,
    ).stdout
    data = json.loads(out or "[]")
    data = data if isinstance(data, list) else [data]
    return {d["p"]: bool(d["ok"]) for d in data}


def sha256(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def resolve(exe_names: list[str]) -> dict[str, dict]:
    """Status of each tool: path, signed, sha256. Writes tools.lock.json."""
    found = find(exe_names)
    # A .NET apphost loads the DLL next to it, so that file must be signed too.
    targets = [p for exe in found.values() for p in (exe, exe.with_suffix(".dll")) if p.exists()]
    signed = signatures(targets)
    result = {}
    for name, path in found.items():
        dll = path.with_suffix(".dll")
        ok = signed.get(str(path), False) and (not dll.exists() or signed.get(str(dll), False))
        result[name] = {"path": str(path), "signed": ok, "sha256": sha256(path)}
    LOCK.parent.mkdir(exist_ok=True)
    LOCK.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
