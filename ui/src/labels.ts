/** Plain names for tables, so nobody needs to know which tool made them. */
const NAMES: Record<string, string> = {
  events: "Timeline",
  files: "Files",
  jobs: "Tool runs",
  mftecmd_mft: "Master File Table",
  evtxecmd_evtx: "Event logs",
  pecmd_prefetch: "Prefetch",
  pecmd_timeline: "Prefetch run times",
  appcompatcacheparser_shimcache: "Shimcache",
  lecmd_lnk: "Shortcut files (LNK)",
  jlecmd_automatic: "Jump lists",
  jlecmd_jumplist_customdestinations: "Jump lists (pinned)",
  rbcmd_recyclebin: "Recycle Bin",
  sbecmd_shellbags: "Folders opened (shellbags)",
  srum_network_usage: "Network usage per program",
  recmd_registry: "Registry (all entries)",
  hidden_content: "Hidden and disguised files",
  file_hashes: "Signatures and known hashes",
  online_hashes: "Online hash lookup (CIRCL)",
  virustotal: "VirusTotal",
  mhr_hashes: "Malware Hash Registry (Team Cymru)",
  bazaar_hashes: "MalwareBazaar",
  registry_log_changes: "Registry: changed by transaction logs",
  skype_messages: "Skype messages",
  skype_contacts: "Skype contacts",
  skype_accounts: "Skype accounts",
  skype_transfers: "Skype file transfers",
  skype_calls: "Skype calls",
  outlook_messages: "E-mails",
  outlook_attachments: "E-mail attachments",
  content: "File contents",
  mem_info: "Memory: system information",
  mem_pslist: "Memory: processes",
  mem_pstree: "Memory: process tree",
  mem_psscan: "Memory: processes found by scanning",
  mem_cmdline: "Memory: command lines",
  mem_netscan: "Memory: network",
  mem_svcscan: "Memory: services",
  mem_malfind: "Memory: suspicious regions (malfind)",
  mem_run_keys: "Memory: Run keys",
};
const PREFIXES: [string, string][] = [
  ["mem_", "Memory: "],
  ["recmd_registry_", "Registry: "],
  ["sqlecmd_chromiumbrowser_", "Chrome/Edge: "],
  ["sqlecmd_firefox_", "Firefox: "],
  ["sqlecmd_", "Database: "],
  ["srumecmd_", "Usage (SRUM): "],
  ["amcacheparser_amcache_", "Amcache: "],
  ["wxtcmd_", "Windows Timeline: "],
  ["sumecmd_", "Server access: "],
];

export function label(table: string): string {
  if (NAMES[table]) return NAMES[table];
  const [prefix, title] = PREFIXES.find(([p]) => table.startsWith(p)) ?? ["", ""];
  return title + table.slice(prefix.length).replace(/_output$/, "").replace(/_/g, " ");
}
