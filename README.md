# ArtifactHub

[![build](https://github.com/malikovvramil/ArtifactHub/actions/workflows/ci.yml/badge.svg)](https://github.com/malikovvramil/ArtifactHub/actions/workflows/ci.yml)

One Windows app for digital forensics. Give it a disk image, a memory image and a
packet capture; it runs Eric Zimmerman's tools, Volatility 3, tshark and its own
parsers side by side, and puts the results in one case that you can search,
filter and correlate.

![Choosing what to read from a disk](docs/screenshots/case.png)

![Overview of a network capture](docs/screenshots/overview.png)

| Timeline | Indicators |
|---|---|
| ![One timeline](docs/screenshots/timeline.png) | ![Indicators list](docs/screenshots/indicators.png) |

*The screenshots show made-up data.*

## What it does

**Evidence**
- AD1, E01, VHDX and raw disk images, triage folders (NTFS and FAT)
- Memory images, with the page file
- `.pcap` / `.pcapng` captures, or ready Zeek logs
- A whole evidence folder at once, and several computers in one case

**Parsing**
- Zimmerman tools: MFT and USN journal, event logs, registry, Prefetch, Amcache,
  Shimcache, LNK and Jump Lists, ShellBags, Recycle Bin, SRUM, SUM, browser and
  other SQLite databases, Windows Timeline
- Built in: local and domain accounts (SAM, SECURITY, NTDS.dit), Outlook mail,
  Skype, IE/Edge WebCache, small and deleted files kept in the MFT, hidden and
  disguised files, text inside files and databases
- Memory: Volatility 3 plugins, dumping of files and processes
- Network: conversations, DNS, HTTP, TLS names and certificates, carried files,
  clear-text passwords, warnings, stream follow

**Investigation**
- One timeline for disk, memory and network, with tags and notes
- Search across every table and every computer
- Trace a file, user or value; execution chain with decoded PowerShell
- Memory compared with the disk, remote addresses compared with the logs
- Indicators list, known-good hiding, hex / registry / SQLite viewers, decoder
- HTML report with case number, examiner and the SHA-256 and MD5 of each input; an
  E01 is also checked against the hash stored in it

**Detection**
- Sigma rules on event logs, YARA rules on files and memory
- Password check against a wordlist
- Signatures and hash sets (NSRL), and optional online lookups

## Privacy and safety

Online lookups are **off until you ask for them**, and an **Offline** setting blocks
every lookup the app sends itself, and the "Open on …" buttons that would open the
service's page in your browser. Memory analysis downloads Windows symbol files from Microsoft
the first time (their name and ID are sent, nothing from the image), unless **Offline**
is on. Only hashes or single values (an address, a domain, a URL) are sent,
never files. API keys are stored encrypted for your Windows account.

Evidence is only read. Programs from the evidence are never run; files you take out
of it can be packed into a ZIP with the password `infected`.

## Download

For Windows 10 or 11, 64-bit:

1. Take the zip from the [releases page](https://github.com/malikovvramil/ArtifactHub/releases/latest)
   and unzip it.
2. In that folder, download the forensic tools:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\get-tools.ps1
   ```

3. Start `artifacthub.exe`.

The script takes the tools from their publishers into `tools\` and checks each
download (SHA-256, or the publisher's signature for Zimmerman's tools). Add `-Gui`
for Timeline Explorer and Registry Explorer. It says what else is missing: the .NET
Desktop Runtime for the tools, and Wireshark for packet captures.

The programs are built by GitHub Actions and are not code-signed, so SmartScreen or
an antivirus may warn.

## Build

Windows 10 or 11 (x64), with:

- [Rust](https://rustup.rs/) 1.94 or newer and the Visual Studio C++ Build Tools
- [Node.js](https://nodejs.org/) 22.12 or newer
- the [.NET Desktop Runtime](https://dotnet.microsoft.com/download) 9 (newer builds
  of the Zimmerman tools need 10)

```powershell
git clone https://github.com/malikovvramil/ArtifactHub.git
cd ArtifactHub
npm --prefix ui ci
npm --prefix ui run build
cargo build --release
.\target\release\artifacthub.exe
```

Build the UI before `cargo build`: the app embeds `ui\dist`. The first build takes
a while, as DuckDB is compiled from source.

Command line: `.\target\release\ah.exe <evidence> <case folder>`, see
[all commands](docs/USAGE.md#command-line).

## Tools you download yourself

None of these are in the repository. `get-tools.ps1` fetches all but Wireshark and
the hash sets into `tools\` beside it; this table is for doing it by hand. A part
whose tool is missing does not run; the rest works.

| Tool | Used for | Put it in |
|---|---|---|
| [Eric Zimmerman's tools](https://ericzimmerman.github.io/) | disk artifacts | anywhere under `tools\` (or install with Chocolatey). RECmd needs its `BatchExamples` folder |
| [Volatility 3](https://github.com/volatilityfoundation/volatility3/releases), `volatility3-win-exes-2.28.2.zip` | memory | `tools\volatility3\bin\` |
| [Wireshark](https://www.wireshark.org/) | captures | installed in `Program Files` |
| [YARA-X](https://github.com/VirusTotal/yara-x/releases) **1.25.0**, C API library | YARA | `tools\yara-x-capi\yara_x_capi.dll` |
| [YARA Forge](https://github.com/YARAHQ/yara-forge/releases), core rules | YARA | `tools\yara-forge\packages\core\yara-rules-core.yar` |
| [Sigma](https://github.com/SigmaHQ/sigma/releases), `sigma_core.zip` | Sigma | `tools\sigma\rules\` |
| NSRL RDSv3 or your own hash lists | known files | `hashsets\` |

The Zimmerman tools and Wireshark are run only with their publisher's signature,
Volatility and the YARA-X library only with the expected SHA-256. One exception:
SQLite's `e_sqlite3.dll`, which the publisher ships unsigned with some tools.
`get-tools.ps1` records its SHA-256 and a different file is refused later; installed
by hand, it is accepted and recorded in `tools.lock.json`.

Set `ARTIFACTHUB_HOME` to keep `tools\`, `cases\`, settings and keys somewhere else.

## Documentation

- [Using ArtifactHub](docs/USAGE.md): cases, memory, captures, lookups, command line
- Parser definitions: `defs\` (one YAML file per parser), `core\memory.yaml`,
  `core\pcap.yaml`. They are compiled into the program.

## How it works

Evidence is only read. A run copies what the tools need into the case folder, runs
the tools and built-in parsers over the copies, and loads their tables into one
DuckDB database per computer. The timeline, search, indicators and report are all
made from those tables.

| Folder | What is in it |
|---|---|
| `core\src` | the library and the `ah` command: image readers (`ad1.rs`, `disk.rs`), runs (`engine.rs`), loading and timeline (`ingest.rs`), search and report (`query.rs`), memory, `pcap\`, Zeek, Sigma, YARA and the built-in parsers |
| `defs` | one YAML file per parser: the tool, the files it needs, the tables and timeline events it gives |
| `src-tauri\src` | the window's commands, by subject: cases, runs, queries, viewer, online, exports |
| `ui\src` | the React interface |

## How it was built

A student project from December 2026. Much of the code was written with an AI
coding assistant (Claude Code); the direction, the requirements and the testing on
training cases are the author's.

## Development

```powershell
cargo test --release -p artifacthub-core
```

```powershell
cargo clippy --release --workspace --all-targets
```

## Limitations

- Not validated against a reference image with known answers, and not a substitute
  for a validated tool.
- VMDK, BitLocker volumes, EFS files and NTFS- or CompactOS-compressed content are
  not read. The report's "Not examined" section says what a disk run left out.
- The programs are not code-signed.

## A note on results

This is a student project made for learning digital forensics. Flags, warnings and
rule matches are pointers to check, not verdicts. Verify what matters with a second
tool.

## Licence

[MIT](LICENSE). See [third-party notices](THIRD-PARTY-NOTICES.md). Volatility 3 has
its own licence (VSL 1.0).
