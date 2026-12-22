# ArtifactHub

One Windows app for Eric Zimmerman's forensic tools: import an AD1 image, a disk
image or a triage folder, run the parsers side by side, and search everything in
one place.

Disk images: E01, raw (`.dd`, `.raw`, `.img`) and split raw (`.001`), with MBR or
GPT partitions. Only NTFS volumes are read. BitLocker volumes, EFS files and
NTFS- or CompactOS-compressed files can not be read yet. VMDK is not supported.

## Build and run

Needs Rust, Visual Studio C++ Build Tools, Node, the .NET runtime the tools use,
and the tools themselves (Chocolatey install or a `tools\` folder).

```powershell
npm --prefix ui install
npm --prefix ui run build
cargo build --release
.\target\release\artifacthub.exe
```

Command line: `.\target\release\ah.exe <evidence> <case folder>`

Tool definitions are in `defs\`, one YAML file per parser.

## Signatures and hashes

"Signatures and known hashes" checks each program's Windows signature on this
computer and looks its hash up in the sets placed in `hashsets\`: NSRL RDSv3
databases (`.db`) or text lists of SHA-1 / SHA-256 values (`.txt`, `.csv`).

"Online hash lookup (CIRCL)" is off unless ticked. It sends the SHA-1 of each
program, and nothing else, to [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/),
whose data is licensed CC-BY.

Right-click any file and choose "Check online" for one file. The services are
ticked in that panel; only VirusTotal is on at first. Only hashes are sent, never
files.

| Service | Key | All programs | Terms |
|---|---|---|---|
| VirusTotal | yours | "Online checks" button: unsigned ones, four a minute | free key: not for business work |
| MalwareBazaar (abuse.ch) | yours, free | tick it in the Case tab | not-for-profit |
| Team Cymru Malware Hash Registry | none | tick it in the Case tab | non-commercial; query is not encrypted |

Keys are kept encrypted for your Windows account in `vt.key` and `mb.key`, which
Git ignores. A file a service detects or lists is never hidden as known-good
once that result is in the case.

A listed hash means the file is known, not that it is safe.
