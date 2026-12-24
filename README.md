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

## Packet captures

A `.pcap` or `.pcapng` file can be analysed on its own or added to a case that has
a disk or memory. It is read by `tshark` from an installed
[Wireshark](https://www.wireshark.org/) (`Program Files\Wireshark`), which is run
only when it carries the Wireshark Foundation's signature.

On the Case screen choose the file and press **Analyse capture**, or use
`.\target\release\ah.exe pcap <capture> <case folder>`. Keep the case folder
outside the folder the capture is in.

Results are the "Capture:" tables, the "Network capture" page of the Overview and
events in the Timeline and Search:

- conversations, DNS lookups, HTTP requests and TLS server names; a TCP
  conversation says how it went (no answer, refused, reset, closed);
- **server certificates** that went unencrypted (up to TLS 1.2): who it is for,
  who issued it, when it is valid and whether it is self-signed;
- **warnings**: port scans and address sweeps, names that look like DNS
  tunneling, self-signed and expired certificates. They are pointers, not proof;
- **unencrypted messages**, so that Search finds words that went over the wire;
- **files in the traffic**, with their type, size, SHA-256 and, for documents, text;
- **hosts** (address, MAC, names, user names) and **passwords sent unencrypted**;
- **processes**, when the `.pcapng` records them (Windows captures by Dumpcap 5 do):
  PID, command line, parent, user, start time, and which process each conversation
  and request belongs to;
- **addresses beside memory and the logs**: each address next to the processes
  memory shows talking to it and the event log records that name it, and whether
  it was contacted at regular intervals (beaconing). It is made again after a disk
  or memory run.

Right-click a row and choose **Follow TCP / UDP / HTTP stream** to read one
conversation, both sides in colour, as text or hex, with a find box. "Copy
Wireshark filter" gives the filter that shows the same conversation in Wireshark.
**Decode** beside a message opens its bytes on the Decode page, where XOR takes a
one-byte, hex or text key.

**Hide noise** leaves out device discovery and vendors' update, telemetry and
certificate traffic. Right-click a name or address to hide your own as well. Rows
that memory, the logs, a transferred file or a password point to stay, the number
hidden is shown, and nothing is deleted. A name in traffic can be forged, so turn
it off before concluding something is not there.

Nothing is looked up on the network, and transferred files are never written to
disk, as they can be live malware. Encrypted traffic is not decrypted. Files sent
over SMB are not put together again.

## Zeek (Bro) logs

Logs that Zeek has already written can be used in place of a capture. Zeek is not
needed and nothing is run. On the Case screen press **Zeek logs…**, choose their
folder and press **Import Zeek logs**, or use
`.\target\release\ah.exe zeek <logs folder or file> <case folder>`. Giving one
`.log` or `.log.gz` file reads the whole folder it is in; subfolders are not read.

Read: `conn`, `dns`, `http`, `ssl`, `x509`, `files`, `notice` and `weird` logs, as
TSV or JSON lines, plain or gzip, rotated names included. They fill the same
"Capture:" tables, Overview page, Timeline and Search as a capture, and replace an
earlier capture of the case. Lines that can not be read are skipped and counted.
The warnings are those of Zeek's own `notice` and `weird` logs.

What Zeek does not record stays empty: no streams to follow, Wireshark filters,
processes, message contents, hosts or passwords. Files are listed from
`files.log` with the hashes Zeek made (SHA-256 only if it was set up to; MD5 and
SHA-1 are in the Text column); what Zeek extracted is never opened.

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

Keys are entered under "API keys" and kept encrypted for your Windows account in
`vt.key`, `mb.key` and `abuseipdb.key`, which Git ignores. A file a service
detects or lists is never hidden as known-good once that result is in the case.

A listed hash means the file is known, not that it is safe.

## Reputation of addresses, domains, URLs and hashes

In the Indicators tab, "Check reputation" asks about the ticked rows, or all
that are listed, after showing how many requests go where. In any data table,
right-click a value and choose "Check reputation" for that one.

| Service | Takes | Key | Limit and terms |
|---|---|---|---|
| VirusTotal | IP, domain, URL, hash | yours | free: 4 a minute, 500 a day; not for business work |
| AbuseIPDB | IP | yours, free at abuseipdb.com | 1,000 a day |
| ThreatFox (abuse.ch) | IP, domain, URL, hash | the MalwareBazaar one | fair use; not for commercial use |

Nothing is sent until you click, and only the value itself. Never sent: private
and reserved addresses, internal names (no dot, `.local`, `.lan`, `.corp` and
the like) and names holding the case's own computer, domain or user names as far
as the case knows them. A URL goes without user info, query string and fragment;
only web and FTP URLs go at all. An address counts as listed by ThreatFox when
it is listed alone or with any port.

The answers are kept in the case (table "Reputation checks"), survive a new disk
run and are not asked again unless you choose "Ask again". "No detections" or
"not listed" does not mean safe.
