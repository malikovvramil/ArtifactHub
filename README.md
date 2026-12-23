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

## Memory images

A Windows RAM image can be analysed on its own or added to a case that has a
disk. The work is done by [Volatility 3](https://github.com/volatilityfoundation/volatility3),
run as a separate program. Get `volatility3-win-exes-2.28.2.zip` from its release
page and unpack it into `tools\volatility3\bin`. Only the `vol.exe` of that
release is run.

On the Case screen choose the image (and the pagefile, if you have it), tick the
plugins and press **Analyse memory**. Results are the "Memory:" tables, the
"Memory" page of the Overview and events in the same timeline as the disk.

The first time, Volatility downloads Windows symbol files from Microsoft (their
name and ID are sent, nothing from the image). Tick **Offline** to prevent this;
analysis then needs the symbols already in `tools\volatility3\symbols`.

### Memory and disk side by side

After a memory or disk run two tables are made again:

- **Processes compared with the disk**: for each process its file on the disk,
  Prefetch runs, Amcache hash, signature, what starts it (service, Run key,
  task), its connections, and what stands out about it (injected code, hidden,
  wrong folder, unexpected parent, file not on the disk).
- **Remote addresses and the logs**: each address in memory and the event log
  records that name it.

These are hints to check, not verdicts.

### Taking files out

Right-click a row of a "Memory:" table to dump a file (from `Files in memory`)
or a process (program, injected code, DLLs, all memory). Right-click any file to
add it to **Samples**. The Samples screen writes them into a ZIP with the
password `infected`, for a malware analysis machine; "Collect what stands out"
dumps the marked processes first. ArtifactHub never runs these files.

Dumps and samples are ordinary files in the case folder, so antivirus on this
computer may remove malicious ones. Missing ones are reported.

Volatility has its own [license](https://github.com/volatilityfoundation/volatility3/blob/develop/LICENSE.txt)
(VSL 1.0): software that runs it and reads its results must have its source
published when it is given to others.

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
