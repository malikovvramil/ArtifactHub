# Plan: ArtifactHub, one desktop app for Eric Zimmerman's tools

## Context
The Zimmerman (EZ) tools are run one at a time and each writes its own CSV layout, so correlating results is manual work. The goal is a Windows app with a good GUI, for you and other examiners: choose evidence, run the right tools, investigate everything in one timeline, report findings.

**Current state:** `forensics\` holds only `Data_Leakage_Report.docx` (left untouched). Python 3.13, Node, Git and .NET 8/9/10 runtimes are installed.

**EZ tools already on this PC** (Chocolatey, under `C:\ProgramData\chocolatey\lib\<package>\tools\`):
- Every tool in section 3 was found except **SBECmd** (a `lib-bad\sbecmd` folder suggests its install failed) and TimeApp/XWFIM are present too. KAPE was not found.
- Checked samples (MFTECmd, PECmd, EvtxECmd, AmcacheParser, Timeline Explorer): version 2026.5.0, .NET 9 builds, valid "ZimTech LLC" signature.
- A partial second copy is in `Desktop\flarevm\samples\eztools`; the app will not use it by default.
- Use the real executables under `lib`, not the launchers in `chocolatey\bin`.

**Assumptions (change any before approving)**
- Input is an **AD1 image** (imported directly), a triage folder, or an already mounted image. No E01 mounting or live-system collection in version 1.
- Windows 10/11 x64 only, free to use, works offline after the tools are downloaded.
- Name: **ArtifactHub**, in `C:\Users\ramel\Desktop\ArtifactHub`. All project work happens there.

## 1. Examiner workflow (what the app does)

| # | Step | What happens | Output |
|---|------|--------------|--------|
| 0 | First run | Check .NET 10, download tools, verify signatures | `tools\` + `tools.lock.json` |
| 1 | New case | Name, examiner, case number, source time zone, case folder | `case.json`, `case.duckdb` |
| 2 | Add evidence | Pick folder or drive; read-only scan | Artifact inventory |
| 3 | Review | Tick artifacts and tools; see what is missing | Job list |
| 4 | Parse | Run jobs with progress, cancel, retry | Raw CSVs + logs |
| 5 | Ingest | Load CSVs, normalize to UTC events | Database tables |
| 6 | Investigate | Timeline, search, filter, pivot, tag, note | Tagged events |
| 7 | Report | Export tagged findings and run record | HTML, CSV |

Rules that apply throughout:
- Never write inside the evidence folder. Output goes to the case folder, and the app refuses a case folder inside the evidence.
- Every job records tool name, version, full command, start/end time, exit code, and SHA-256 of input files and outputs.
- A failed tool never stops the run; it is shown as failed with its log.
- Zero results and "not parsed" are shown differently.

### AD1 import (stage 2)
- `app\core\ad1.py` reads the AD1 without mounting it, lists its tree, and extracts only the artifacts the tool definitions need into `case\extracted\`.
- Keep original paths and timestamps (recorded in the database; file system dates on extracted copies are not trusted). Reject names that escape the folder, shorten or map invalid Windows names, and record the mapping.
- Handle split segments (`.ad1`, `.ad2`, ...). Report encrypted AD1 as unsupported.
- Reader: adapt an existing permissive parser (candidates: [ad1-viewer](https://github.com/anir0y/ad1-viewer) or AD1-Bridge, listed as MIT; pyad1, Apache-2.0). Review the code and license first.
- Check: extracted file hashes match the hashes stored in the AD1 and an FTK Imager export.
- First test case: CyberDefenders "CorporateSecrets", already at `Desktop\flarevm\samples\33-CorporateSecrets\temp_extract_dir\CorprateSec.ad1` (774 MB). A string search shows names of registry hives, Prefetch, event logs, LNK, Jump Lists, SRUM and `$MFT`; this is not yet a parsed listing. No `Amcache.hve` name was seen.

## 2. Architecture

```
React UI (pywebview window)
      | JS <-> Python bridge (no network port)
Python core
  case -> scanner -> job runner -> ingester -> query / report
      |                  |
 tool definitions    EZ tool .exe files
      |
 DuckDB (one file per case)
```

- **Backend:** Python 3.13, `duckdb`, `pywebview`, `pydantic`, `pytest`.
- **Frontend:** React, TypeScript, Vite, AG Grid Community (rows fetched page by page; sort and filter run in DuckDB).
- **Packaging:** PyInstaller, then an Inno Setup installer.

```
Desktop\ArtifactHub\
  app\core\      case.py, scanner.py, runner.py, ingest.py, query.py, report.py, toolmgr.py
  app\tools\     one YAML per tool
  app\bridge.py  functions the UI may call
  app\main.py
  ui\src\        screens\, components\
  tests\         unit\, fixtures\
  docs\
```

### Tool definition (the key pattern)
One file per parser; adding a tool means adding a file and a sample CSV test.

```yaml
id: pecmd
name: PECmd
exe: PECmd.exe
artifact: {glob: ["**/Windows/Prefetch/*.pf"], mode: directory}
args: ["-d", "{input_dir}", "--csv", "{out_dir}", "--csvf", "prefetch.csv"]
outputs:
  - file: prefetch.csv
    table: prefetch
    events:
      - {time: LastRun, type: "Program executed", path: ExecutableName}
```

Arguments and column names are confirmed against each tool's `--help` and real output before its file is written; the above is illustrative.

### Data model
- `evidence(id, path, added_at)`
- `jobs(id, tool, version, command, status, exit_code, started, finished, log_path)`
- `files(job_id, role, path, sha256)`
- one raw table per output, all original columns kept
- `events(id, ts_utc, time_kind, event_type, artifact, host, user, path, description, job_id, source_table, source_row)`
- `tags(event_id, tag, note, author, created_at)`

One CSV row can create several events (for example several run times). Every event links back to its raw row.

## 3. Tool coverage, in order

| Wave | Tools | Gives you |
|------|-------|-----------|
| 1 | MFTECmd, PECmd, AmcacheParser, EvtxECmd | File activity, execution, event logs |
| 2 | RECmd, AppCompatCacheParser, SBECmd, LECmd, JLECmd, RBCmd | Registry, folder access, shortcuts, deleted files |
| 3 | SrumECmd, SumECmd, SQLECmd, WxTCmd, RecentFileCacheParser | Usage databases, activity history |
| Helpers | RLA, bstrings, VSCMount, iisGeoLocate | Offered as manual actions |
| GUI tools | Registry Explorer, ShellBags Explorer, MFTExplorer, JumpList Explorer, Timeline Explorer, EZViewer, SDB Explorer, Hasher, TimeApp, XWFIM | "Open in..." button or a Tools menu |

KAPE is not downloaded or bundled; the app can accept a folder KAPE collected. Its license needs checking before any closer integration.

## 4. Tool manager
- **First look for installed tools** (Chocolatey `lib`, or a folder the user picks) and use them as they are. Download only what is missing, such as SBECmd here.
- Read each tool's version and .NET target from its own files; accept .NET 9 and 10 builds.
- Download from `https://download.ericzimmermanstools.com/net/<Name>.zip` (.NET 10 builds) into the app's `tools\` folder.
- No published file hashes were found, so verify each executable's Authenticode signature and signer, and refuse to run unsigned or changed ones.
- Extract safely (reject paths that escape the folder). Record URL, ETag, version and SHA-256 in `tools.lock.json`.
- Updates only when the user asks, so a case stays reproducible.
- Offline option: point the app at an existing tools folder.
- Only MFTECmd's MIT license was seen. Downloading on each user's machine avoids redistributing anything.

## 5. Screens
1. **Home:** recent cases, new case, tool status.
2. **Evidence:** artifact inventory with found / missing / selected.
3. **Run:** job queue, progress, live log, retry.
4. **Timeline:** virtual grid, time range, artifact and type filters, text search, "±5 minutes around this", "everything about this file", raw-row side panel.
5. **Artifacts:** one table per parser for people who want the original columns.
6. **Findings:** tagged events and notes.
7. **Report:** choose sections, export.

Dark and light theme, keyboard shortcuts for tagging, UTC shown by default with a clearly labelled local-time option.

## 6. Safety requirements
- Evidence is untrusted: file names and log text are shown as plain text only, with no raw HTML in the UI or report.
- Run tools with an argument list, never a shell string.
- Neutralize spreadsheet formulas in exported CSVs.
- The bridge exposes named functions only and accepts no raw SQL or arbitrary paths from page content.

## 7. Development stages
Each stage ends with a Git commit (the folder is not yet a repository) and must pass its check before the next begins.

| Stage | Tasks | Done when |
|-------|-------|-----------|
| 0 Setup | Create `Desktop\ArtifactHub` and `tools\`; you add `tools\` to Kaspersky exclusions; download SBECmd there and verify its signature; repo, virtual env, UI scaffold | SBECmd runs `--help`; window opens from one command |
| 1 Tool manager | Detect installed tools, signature check, lock file, download missing ones | Installed wave 1 tools run `--help` |
| 2 Engine (no GUI) | Case, scanner, runner, wave 1 definitions | A command-line run parses a sample folder |
| 3 Data | Ingest, `events` table, queries | Sample events match the raw CSVs |
| 4 GUI core | Home, Evidence, Run, Timeline | Whole workflow works by clicking |
| 5 Coverage | Waves 2 and 3, helpers, "Open in..." | Each tool has a definition and test |
| 6 Findings | Tags, notes, report export | Report reproduces tagged events |
| 7 Release | Installer, user guide, license, clean-machine test | Another person installs and finishes a case |

Stages 0 to 4 make the first usable version.

## 8. Verification
- **Unit tests:** scanner matching, argument building, ingest and time conversion, using small sample CSVs.
- **Parity test:** row counts and sampled values match a manual run of the same tool.
- **Integrity test:** hash all evidence before and after a run; nothing changes.
- **End to end:** run a public practice image (for example NIST CFReDS "Data Leakage Case", mounted read-only) and check known activity appears at the expected UTC times.
- **Scale test:** 2 million events; target under 2 s for a filter or page change.
- **Failure tests:** corrupt artifact, missing tool, cancelled job, long and non-ASCII paths.
- **Clean machine:** install on a Windows VM without Python or Node; check the .NET 10 and WebView2 prompts.

## Risks
| Risk | Response |
|------|----------|
| A tool update changes CSV columns | Lock versions; check expected columns and report mismatches |
| Antivirus flags tools or the packaged app | Signature check; document it; consider code signing |
| Very large MFT or event logs | Stream ingest, page queries, filter before loading |
| Some parsers need dirty hives or databases repaired | Work on copies in the case folder and record it |

## Antivirus (Kaspersky)
- You add only `C:\Users\ramel\Desktop\ArtifactHub\tools` to exclusions; the app and I do not change antivirus settings.
- Case folders and extracted evidence stay outside the exclusion, so they are still scanned. If Kaspersky quarantines an extracted file, the job reports it as missing.
- `tools\` is not committed to Git.

## First test: CorporateSecrets
- Used only as the first trial image. The lab is already solved, so the user's answers become the expected-results checklist (ask for them when the first parse works).

## Change: Rust + Tauri (decided by the user)
- Replaces the Python backend, pywebview and PyInstaller in sections 2 and 7 with Rust, Tauri 2 and Tauri's installer.
- Kept: React UI, the tool YAML files, the DuckDB schema (duckdb crate, bundled).
- The Python engine is a reference prototype until the Rust version matches its row counts, then it is removed.
- Needs: Rust (rustup) and Visual Studio 2022 Build Tools with the C++ workload.
