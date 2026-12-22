# ArtifactHub

One Windows app for Eric Zimmerman's forensic tools: import an AD1 image or a
triage folder, run the parsers side by side, and search everything in one place.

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

VirusTotal is separate and needs your own API key, entered in the app (the
"VirusTotal" button on the Files and signature tables). The key is kept encrypted
for your Windows account in `vt.key`, which Git ignores. Only SHA-256 values are
sent, never files. The batch asks about programs without a valid signature, at the
free key's pace of four a minute; right-click any file to ask about it alone. A
free key may not be used for business work.

A listed hash means the file is known, not that it is safe.
