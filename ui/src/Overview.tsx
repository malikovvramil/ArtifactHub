import { DataTable, useLayout, type Column } from "./DataTable";
import { useEffect, useState } from "react";
import { api, type Clock, type Filter, type Page, type Rule } from "./api";
import { Detail, type Entry } from "./Detail";
import { EMPTY } from "./FilterBar";
import { label } from "./labels";
import { useTime } from "./time";
import { setKnown, useKnown, type Known } from "./known";
import { SideList } from "./SideList";
import { HASH_TABLES, PasswordCheck, useChecked } from "./Passwords";
import "./overview.css";

/** One ready-made answer: a table, the columns that matter and an optional filter. */
type Card = {
  title: string;
  source: string;
  columns?: string[];
  where?: Rule[];
  sort?: string;
  /** Event logs name the user in different fields, so look everywhere. */
  userAnywhere?: boolean;
  /** Rows shown, when more than the usual dozen are needed. */
  limit?: number;
  /** The card links to the Execution view. */
  execution?: boolean;
};
type Question = { title: string; note: string; cards: Card[] };

const is = (column: string, op: string, value = ""): Rule => ({ column, op, value });
const all = (...items: Rule[]): Rule => ({ any: false, items });
const any = (...items: Rule[]): Rule => ({ any: true, items });

const events = (title: string, ids: string, channel: string, more: Rule[] = []): Card => ({
  title,
  source: "evtxecmd_evtx",
  sort: "TimeCreated",
  userAnywhere: true,
  columns: ["TimeCreated", "EventId", "MapDescription", "PayloadData1", "PayloadData2", "UserName", "RemoteHost"],
  where: [is("Channel", "contains", channel), is("EventId", "is one of", ids), ...more],
});

const QUESTIONS: Question[] = [
  {
    title: "System",
    note: "From the registry, which stores times in UTC.",
    cards: [{
      title: "Computer", source: "recmd_registry", columns: ["ValueName", "ValueData"],
      where: [
        is("Category", "is", "System Info"),
        is("ValueName", "is one of",
          "ComputerName|ProductName|EditionID|CurrentVersion|CSDVersion|CurrentBuildNumber|RegisteredOwner|InstallDate|TimeZoneKeyName|ShutdownTime|DhcpIPAddress|IPAddress|DhcpServer|LeaseObtainedTime|LeaseTerminatesTime|LastLoggedOnUser|LastLoggedOnDisplayName|LastUsedUsername"),
      ],
      limit: 20,
    }],
  },
  {
    title: "Users and logons",
    note: "Local accounts come from SAM, domain accounts from a domain controller's NTDS.dit, logons from the Security log, which only keeps recent events.",
    cards: [
      { title: "Domain accounts and password hashes", source: "ntds_accounts",
        columns: ["User", "Type", "Enabled", "Groups", "NTHash", "PasswordSet", "LastLogon", "RID"] },
      { title: "Domain groups and members", source: "ntds_groups",
        columns: ["Group", "Member", "MemberType", "How"] },
      { title: "Local accounts and password hashes", source: "sam_accounts",
        columns: ["User", "Enabled", "NTHash", "PasswordSet", "LastLogon", "RID"] },
      { title: "Cached domain logons", source: "cached_logons", columns: ["User", "Domain", "DCC2", "Iterations"] },
      { title: "LSA secrets", source: "lsa_secrets", columns: ["Name", "Value", "Updated"] },
      { title: "Accounts", source: "recmd_registry_useraccounts", sort: "LastLoginTime",
        columns: ["UserName", "UserId", "TotalLoginCount", "LastLoginTime", "CreatedOn", "PasswordHint", "Groups"] },
      events("Sign-ins at the computer or by Remote Desktop", "4624", "Security",
        [is("PayloadData2", "is one of", "LogonType 2|LogonType 7|LogonType 10|LogonType 11"),
          is("PayloadData1", "does not contain", "Window Manager\\"), is("PayloadData1", "does not contain", "Font Driver Host\\")]),
      events("Sign-ins over the network", "4624", "Security", [is("PayloadData2", "is", "LogonType 3")]),
      events("Failed sign-ins", "4625", "Security"),
      events("Accounts created, changed or deleted", "4720|4722|4724|4725|4726|4732|4733", "Security"),
      events("Sessions (local and Remote Desktop)", "21|23|24|25", "TerminalServices-LocalSessionManager"),
      { ...events("Remote Desktop connections made from this computer", "1024|1102", "TerminalServices-RDPClient"),
        columns: ["TimeCreated", "EventId", "MapDescription", "PayloadData1", "UserId"] },
      { title: "Computers typed into Remote Desktop", source: "recmd_registry_terminalserverclient", sort: "LastModified",
        columns: ["HostName", "Username", "LastModified"] },
    ],
  },
  {
    title: "Programs run",
    note: "These sources prove different things. UserAssist and BAM name the user. Prefetch proves a run. Shimcache and Amcache mostly prove the file was there.",
    cards: [
      { title: "Programs antivirus engines know (hash checks)", source: "mhr_hashes",
        where: [is("result", "is", "detected")], columns: ["path", "detection_percent", "last_seen", "sha1"] },
      { title: "Typed in the Run box", source: "recmd_registry_runmru", sort: "OpenedOn", execution: true,
        columns: ["Executable", "OpenedOn", "MruPosition"] },
      { title: "UserAssist", source: "recmd_registry_userassist", sort: "LastExecuted",
        columns: ["ProgramName", "RunCounter", "LastExecuted"], where: [is("LastExecuted", "is not empty")] },
      { title: "Prefetch", source: "pecmd_prefetch", sort: "LastRun", columns: ["ExecutableName", "RunCount", "LastRun"] },
      { title: "Background activity (BAM)", source: "recmd_registry_bamdam", sort: "ExecutionTime", columns: ["Program", "ExecutionTime"] },
      { title: "Amcache", source: "amcacheparser_amcache_unassociatedfileentries", sort: "FileKeyLastWriteTimestamp",
        columns: ["FileKeyLastWriteTimestamp", "FullPath", "SHA1"] },
      { title: "Shimcache", source: "appcompatcacheparser_shimcache", sort: "LastModifiedTimeUTC", columns: ["LastModifiedTimeUTC", "Path", "Executed"] },
      { title: "Data sent per program", source: "srum_network_usage", sort: "BytesSent",
        columns: ["ExeInfo", "UserName", "BytesSent", "BytesReceived", "Timestamp"] },
      { ...events("PowerShell script blocks", "4104", "PowerShell"), columns: ["TimeCreated", "PayloadData1", "PayloadData2"] },
    ],
  },
  {
    title: "Files opened and deleted",
    note: "Unless its text is shown, an entry proves a name was recorded, not what the file contained.",
    cards: [
      { title: "Renamed or moved files (USN journal)", source: "mftecmd_usn", sort: "UpdateTimestamp",
        columns: ["UpdateTimestamp", "Name", "ParentPath", "UpdateReasons"],
        where: [is("UpdateReasons", "contains", "Rename"), is("Extension", "is one of", ".exe|.txt|.ps1|.bat|.zip|.7z"),
          is("ParentPath", "does not contain", "WinSxS")], limit: 20 },
      { title: "Recent documents", source: "recmd_registry_recentdocs", sort: "OpenedOn", columns: ["TargetName", "OpenedOn", "Extension"] },
      { title: "Open and Save windows", source: "recmd_registry_opensavepidlmru", sort: "OpenedOn", columns: ["AbsolutePath", "OpenedOn"] },
      { title: "Shortcut files", source: "lecmd_lnk", sort: "SourceModified", columns: ["LocalPath", "NetworkPath", "SourceModified", "SourceFile"] },
      { title: "Jump lists", source: "jlecmd_automatic", sort: "LastModified", columns: ["Path", "Arguments", "LastModified", "AppIdDescription"] },
      { title: "Folders opened", source: "sbecmd_shellbags", sort: "LastInteracted", columns: ["AbsolutePath", "LastInteracted", "LastWriteTime"] },
      { title: "Deleted to Recycle Bin", source: "rbcmd_recyclebin", sort: "DeletedOn", columns: ["FileName", "FileSize", "DeletedOn"] },
      // Present even when the record of the original name is not.
      { title: "Files still inside the Recycle Bin", source: "files", columns: ["path", "size", "modified"],
        where: [is("path", "contains", "$Recycle.Bin"), is("name", "starts with", "$R"), is("name", "does not end with", ".FileSlack")] },
      { title: "Deleted files still listed in the MFT", source: "mftecmd_mft", sort: "LastModified0x10",
        columns: ["FileName", "ParentPath", "FileSize", "Created0x10", "LastModified0x10"],
        where: [is("InUse", "is", "False"), is("IsDirectory", "is", "False")] },
      { title: "Text of deleted and recycled files, kept in the MFT", source: "resident_files", sort: "Modified",
        columns: ["Path", "OriginalPath", "Deleted", "Size", "Modified", "Text"],
        where: [any(is("Deleted", "is", "True"), is("OriginalPath", "is not empty"))] },
    ],
  },
  {
    title: "Web",
    note: "Browser databases. A visit can also come from a redirect. WebCache is the history, cache, cookies and downloads of Internet Explorer and of other programs that use Windows' web functions, scripts included.",
    cards: [
      { title: "WebCache (Internet Explorer, WinINet)", source: "webcache_entries", sort: "AccessedTime",
        columns: ["AccessedTime", "Kind", "Url", "FileName", "CreatedTime", "ModifiedTime"] },
      { title: "Chrome and Edge history", source: "sqlecmd_chromiumbrowser_historyvisits", sort: "VisitTime (UTC)", columns: ["VisitTime (UTC)", "URLTitle", "URL"] },
      { title: "Firefox history", source: "sqlecmd_firefox_history", sort: "LastVisitDate", columns: ["LastVisitDate", "Title", "URL"] },
      { title: "Searches in Chrome and Edge", source: "sqlecmd_chromiumbrowser_keywordsearches", sort: "LastVisitTime", columns: ["LastVisitTime", "KeywordSearchTerm"] },
      { title: "Downloads in Chrome and Edge", source: "sqlecmd_chromiumbrowser_downloads", sort: "StartTime", columns: ["StartTime", "TargetPath", "TabURL"] },
      { title: "Downloads in Firefox", source: "sqlecmd_firefox_downloads_placesdb", sort: "DateAdded", columns: ["DateAdded", "URL", "Content"] },
      { title: "Typed in Internet Explorer", source: "recmd_registry_typedurls", columns: ["Url", "Timestamp"] },
    ],
  },
  {
    title: "USB and networks",
    note: "Times named LOCAL are in the computer's time zone.",
    cards: [
      { title: "USB devices", source: "recmd_registry_usb", columns: ["DeviceDesc", "FriendlyName", "SerialNumber", "FirstInstalled", "LastConnected"] },
      { title: "USB storage (with serial numbers)", source: "recmd_registry_usbstor",
        columns: ["Manufacturer", "Title", "SerialNumber", "FirstInstalled", "LastConnected", "LastRemoved"] },
      { title: "Disks", source: "recmd_registry_scsi", columns: ["Title", "Manufacturer", "SerialNumber", "LastConnected"] },
      { title: "Volume names", source: "recmd_registry_volumeinfocache", columns: ["DriveName", "VolumeLabel", "Timestamp"] },
      { title: "Known networks", source: "recmd_registry_knownnetworks", columns: ["NetworkName", "FirstConnectLOCAL", "LastConnectedLOCAL", "GatewayMacAddress"] },
      { title: "Network connections (SRUM)", source: "srumecmd_networkconnections_output", sort: "ConnectStartTime",
        columns: ["ProfileName", "InterfaceType", "ConnectStartTime", "ConnectedTime"] },
    ],
  },
  {
    title: "Starts automatically",
    note: "Places that run without the user. Being listed here is normal for most software.",
    cards: [
      { title: "Run keys and other autoruns (Run keys: ATT&CK T1547.001)", source: "recmd_registry", sort: "LastWriteTimestamp",
        columns: ["Description", "ValueName", "ValueData"],
        where: [is("Category", "is", "Autoruns"), is("Description", "does not contain", "TaskCache")] },
      { title: "Scheduled tasks with a command (ATT&CK T1053.005)", source: "recmd_registry_taskcache", sort: "LastStart", columns: ["Path", "Command", "Arguments", "LastStart"], where: [is("Command", "is not empty")] },
      { title: "Services outside System32", source: "recmd_registry_services", columns: ["Name", "ImagePath", "StartMode"], where: [is("ImagePath", "is not empty"), is("ImagePath", "does not contain", "system32")] },
      { ...events("Services installed (ATT&CK T1543.003)", "7045", "System"),
        columns: ["TimeCreated", "EventId", "PayloadData1", "PayloadData2", "ExecutableInfo", "UserName"] },
    ],
  },
  {
    title: "Cleared logs and time changes",
    note: "Ordinary time synchronisation also writes event 4616.",
    cards: [
      { title: "Event log cleared", source: "evtxecmd_evtx", sort: "TimeCreated", userAnywhere: true,
        columns: ["TimeCreated", "Channel", "EventId", "UserName"],
        where: [any(all(is("Channel", "is", "Security"), is("EventId", "is", "1102")), all(is("Channel", "is", "System"), is("EventId", "is", "104")))] },
      events("System time changed", "4616", "Security"),
    ],
  },
  {
    title: "Mail and chat",
    note: "Read from Outlook and classic Skype files by the app itself. Times are stored as UTC.",
    cards: [
      { title: "E-mails", source: "outlook_messages", sort: "Time", columns: ["Time", "Folder", "From", "To", "Subject", "Attachments"] },
      { title: "E-mail attachments", source: "outlook_attachments", sort: "Time", columns: ["Time", "FileName", "Warning", "Size", "From", "To", "Subject"] },
      { title: "Skype messages", source: "skype_messages", sort: "Timestamp", columns: ["Timestamp", "Author", "Partner", "Body"] },
      { title: "Skype contacts", source: "skype_contacts", columns: ["Contact", "DisplayName", "FullName", "Emails", "Country"] },
      { title: "Skype file transfers", source: "skype_transfers", sort: "StartTime", columns: ["StartTime", "PartnerName", "FileName", "FilePath", "FileSize", "Status"] },
    ],
  },
  {
    title: "Hidden and changed",
    note: "Files that hide or disguise something (open one to take the hidden part out), and registry values where the hive file and its transaction logs disagree.",
    cards: [
      // Created and changed to the whole second and before NTFS noted the file: set, not happened.
      { title: "Files with times set by hand", source: "mftecmd_mft", sort: "LastRecordChange0x10",
        columns: ["FileName", "ParentPath", "Created0x10", "Created0x30", "LastModified0x10"],
        where: [is("SI<FN", "is", "True"), is("uSecZeros", "is", "True"), is("Copied", "is", "False"), is("IsDirectory", "is", "False"),
          is("ParentPath", "does not contain", "\\Windows"), is("ParentPath", "does not contain", "\\Program"),
          is("ParentPath", "does not contain", "\\ProgramData")] },
      { title: "Hidden or disguised files", source: "hidden_content", columns: ["severity", "path", "finding", "content", "preview"],
        where: [is("severity", "is not", "low")] },
      { title: "Registry values the transaction logs changed", source: "registry_log_changes",
        columns: ["KeyPath", "ValueName", "InHiveFile", "AfterLogs"] },
    ],
  },
  {
    title: "Installed programs",
    note: "Portable programs do not appear here.",
    cards: [
      { title: "Programs", source: "recmd_registry_uninstall", sort: "InstallDate", columns: ["DisplayName", "DisplayVersion", "Publisher", "InstallDate"] },
      { title: "Store apps", source: "recmd_registry_windowsapp", sort: "InstallTime", columns: ["DisplayName", "KeyName", "InstallTime"] },
    ],
  },
  {
    title: "Memory",
    note: "From the RAM image, as it was at the moment of capture. Times are UTC.",
    cards: [
      { title: "Capture", source: "mem_info", columns: ["Variable", "Value"],
        where: [is("Variable", "is one of", "SystemTime|NtProductType|NtSystemRoot|Major/Minor|KeNumberProcessors")] },
      { title: "What stands out", source: "mem_links", where: [is("Score", "is not", "0")],
        columns: ["Flags", "Process", "PID", "Parent", "Path", "On disk", "Connections"] },
      { title: "Remote addresses", source: "mem_remote", columns: ["Address", "Kind", "Processes", "Ports", "In event logs", "First in logs", "Last in logs"] },
      { title: "Process tree", source: "mem_pstree", columns: ["Tree", "ImageFileName", "PID", "PPID", "CreateTime", "ExitTime", "Cmd"] },
      { title: "Network connections", source: "mem_netscan", sort: "Created",
        columns: ["Owner", "PID", "Proto", "LocalAddr", "LocalPort", "ForeignAddr", "ForeignPort", "State", "Created"],
        where: [is("State", "is not empty"), is("State", "is not one of", "LISTENING|-|N/A")] },
      { title: "Suspicious memory regions", source: "mem_malfind", columns: ["Process", "PID", "Start VPN", "Protection", "Notes", "Hexdump"] },
      { title: "YARA rules on injected code", source: "mem_yara", columns: ["ImageFileName", "PID", "Rule", "Value"] },
      { title: "Services outside System32", source: "mem_svcscan", columns: ["Name", "State", "Start", "Binary", "Binary (Registry)", "Dll"],
        where: [is("Binary (Registry)", "is not empty"), is("Binary (Registry)", "is not one of", "-|N/A"), is("Binary (Registry)", "does not contain", "system32")] },
      { title: "Run keys", source: "mem_run_keys" },
      { title: "Console screen contents", source: "mem_consoles" },
      { title: "Text of small files", source: "mem_resident_files", columns: ["FileName", "OriginalPath", "Size", "Text"] },
    ],
  },
  {
    title: "Network capture",
    note: "From the packet capture or Zeek logs. Times are UTC. Names are only the ones the traffic itself gives; nothing is looked up.",
    cards: [
      { title: "Capture file", source: "pcap_info", columns: ["Variable", "Value"] },
      { title: "Warnings from the traffic", source: "pcap_notices", sort: "Time",
        columns: ["Time", "Notice", "Source", "Destination", "Port", "Detail"] },
      { title: "Processes on the captured computer", source: "pcap_processes", sort: "Started",
        columns: ["Started", "PID", "Name", "CommandLine", "DecodedCommand", "ParentPID", "ParentName", "UserName", "Connections"] },
      { title: "Who connects most", source: "pcap_talkers",
        columns: ["Connections", "Source", "Destination", "DestinationPort", "Protocol", "Bytes sent", "Bytes received", "First", "Last"] },
      { title: "Hosts", source: "pcap_hosts", columns: ["Address", "MAC", "Names", "UserNames", "SeenIn"] },
      { title: "Addresses, beside memory and the logs", source: "pcap_remote",
        columns: ["Address", "Kind", "Names", "Ports", "Bytes to it", "Bytes from it", "Regularity", "In memory", "In event logs"] },
      { title: "Programs received over the network", source: "pcap_files", sort: "Time",
        where: [is("Type", "contains", "Windows program")],
        columns: ["Time", "Source", "Destination", "Name", "Size", "SHA256"] },
      { title: "Files in the traffic", source: "pcap_files", sort: "Time",
        columns: ["Time", "Source", "Destination", "DestinationPort", "Via", "Name", "Type", "Size", "SHA256"] },
      { title: "Passwords sent unencrypted", source: "pcap_credentials", sort: "Time",
        columns: ["Time", "Protocol", "Client", "Server", "UserName", "Password"] },
      { title: "Conversations, most sent first", source: "pcap_conversations", sort: "BytesSent",
        columns: ["Start", "Protocol", "Source", "Destination", "DestinationPort", "Names", "State", "Packets", "BytesSent", "BytesReceived"] },
      { title: "DNS lookups", source: "pcap_dns", sort: "Time", columns: ["Time", "Client", "Query", "Type", "Reply", "Answers"] },
      { title: "HTTP requests", source: "pcap_http", sort: "Time",
        columns: ["Time", "Client", "Method", "URL", "Status", "ContentType", "FileName", "UserAgent"] },
      { title: "TLS server names", source: "pcap_tls", sort: "Time", columns: ["Time", "Client", "Server", "Port", "ServerName", "JA3"] },
      { title: "Server certificates", source: "pcap_certificates", sort: "Time",
        columns: ["Time", "Server", "Port", "Subject", "Issuer", "NotBefore", "NotAfter", "SelfSigned", "AltNames"] },
      { title: "Unencrypted messages", source: "pcap_content", sort: "Time",
        columns: ["Time", "Protocol", "Source", "Destination", "DestinationPort", "Bytes", "Text"] },
    ],
  },
];

const ROWS = 12;

/** The card's filter, narrowed to one user; null when the table does not say who. */
function filterOf(card: Card, user: string, columns: string[]): Filter | null {
  const items = [...(card.where ?? [])];
  if (user) {
    if (card.userAnywhere) items.push(is("", "contains", user));
    else if (columns.includes("User")) items.push(is("User", "is", user));
    else if (columns.includes("UserName")) items.push(is("UserName", "contains", user));
    else return null;
  }
  return { ...EMPTY, rule: { any: false, items }, sort: card.sort ?? "", descending: true };
}

// Only traffic cards leave anything out here; the list is the one the tables use.
const isTraffic = (card: Card) => card.source.startsWith("pcap_");
const shown = (card: Card, filter: Filter, known: Known): Filter =>
  isTraffic(card) ? { ...filter, hide_known: known.on, known: known.rules } : filter;

/** How many rows the card holds, asking the case only when the table list cannot tell. */
async function countOf(card: Card, user: string, tables: Map<string, number>, known: Known) {
  if (!user && !card.where && !(isTraffic(card) && known.on)) return tables.get(card.source) ?? 0;
  const columns = user && !card.userAnywhere ? (await api.page(card.source, EMPTY, 0, 1)).columns : [];
  const wanted = filterOf(card, user, columns);
  // No sorting: only the total is wanted.
  return wanted ? (await api.page(card.source, { ...shown(card, wanted, known), sort: "" }, 0, 1)).total : 0;
}

type Props = { card: Card; user: string; onOpen: (source: string, filter: Filter) => void; onSelect: (row: Entry[]) => void; onExecution: () => void };

function CardView({ card, user, onOpen, onSelect, onExecution }: Props) {
  const [data, setData] = useState<Page | null>();
  const [filter, setFilter] = useState<Filter>();
  const [error, setError] = useState("");
  const time = useTime();
  const known = useKnown();
  const layout = useLayout(`overview:${card.title}:${card.source}`);
  const traffic = isTraffic(card);
  const hashes = HASH_TABLES.includes(card.source);
  const checked = useChecked();

  useEffect(() => {
    let current = true;
    setData(undefined);
    setError("");
    (async () => {
      const columns = user ? (await api.page(card.source, EMPTY, 0, 1)).columns : [];
      const wanted = filterOf(card, user, columns);
      const page = wanted && (await api.page(card.source, shown(card, wanted, known), 0, 200));
      if (!current) return;
      setFilter(wanted ?? undefined);
      setData(page);
    })().catch((e) => current && setError(String(e)));
    return () => void (current = false);
  }, [user, traffic && known, hashes && checked]);

  if (error) return <p className="error">{card.title}: {error}</p>;
  if (data === undefined) return <p role="status">{card.title}: loading…</p>;
  if (data === null || !filter) return <p className="note">{card.title}: does not say which user.</p>;

  // "Tree" holds the names indented; a case read before it has them in "ImageFileName".
  const named = (card.columns ?? []).filter((c) => data.columns.includes(c) && !(c === "ImageFileName" && card.source === "mem_pstree" && data.columns.includes("Tree")));
  const chosen = named.length ? named : data.columns.slice(0, 6);
  // What a password check found stands beside the account.
  if (hashes && data.columns.includes("Password") && !chosen.includes("Password")) chosen.splice(1, 0, "Password");
  const listed = [...new Set([...(data.columns.includes("User") ? ["User"] : []), ...chosen])].map((c) => [c, data.columns.indexOf(c)] as const);
  const at = data.rows.length ? listed.filter(([, i]) => data.rows.some((r) => r[i])) : listed;
  // The registry often records the same value in several keys.
  const unique = [...new Map(data.rows.map((r) => [at.map(([, i]) => r[i]).join("\u0000"), r])).values()];
  const pick = (row: (string | null)[]) => onSelect(data.columns.map((c, i) => [c, row[i]]));

  const columns: Column<(string | null)[]>[] = at.map(([c, i]) => {
    const zone = time.tag(c, unique.map((r) => r[i]));
    return {
      id: c,
      head: <>{c}{zone && <span className="zone">{zone}</span>}</>,
      cell: (row) => time.show(row[i], c),
      td: (row) => ({ title: time.show(row[i], c) }),
    };
  });

  return (
    <div>
      <div className="row">
        <h3>{card.title}</h3>
        <button onClick={() => onOpen(card.source, filter)}>Open all {data.total.toLocaleString()}</button>
        {card.execution && <button onClick={onExecution}>Show the execution chain</button>}
        <span className="note" title={card.source}>{label(card.source)}</span>
        {data.hidden > 0 && <span className="note">{data.hidden.toLocaleString()} everyday rows hidden</span>}
      </div>
      {unique.length === 0 ? <p className="note">{data.hidden > 0 ? "Only everyday traffic here." : "Nothing found."}</p> : (
        <div className="wide">
          <DataTable layout={layout} columns={columns} rows={unique.slice(0, card.limit ?? ROWS)}
            row={(row) => ({ tabIndex: 0, onClick: () => pick(row), onKeyDown: (e) => e.key === "Enter" && pick(row) })} />
        </div>
      )}
    </div>
  );
}

/** Minutes ahead of UTC as "UTC−7" or "UTC+5:30". */
export const utc = (minutes: number) => {
  const all = Math.abs(minutes);
  const rest = all % 60;
  return `UTC${minutes < 0 ? "−" : "+"}${Math.floor(all / 60)}${rest ? `:${String(rest).padStart(2, "0")}` : ""}`;
};
/** A length of time such as "1 h" or "1 h 5 min". */
export const span = (minutes: number) => {
  const all = Math.abs(minutes);
  return [all >= 60 && `${Math.floor(all / 60)} h`, all % 60 && `${all % 60} min`].filter(Boolean).join(" ");
};

/** The time zone the computer was set to, and what a capture says about its clock. */
function TimeZoneNote() {
  const [clock, setClock] = useState<Clock>();
  useEffect(() => {
    let current = true;
    api.clock().then((c) => current && setClock(c), () => {});
    return () => { current = false; };
  }, []);
  if (!clock || (!clock.zone && clock.offset === null && !clock.capture)) return null;
  const { zone, offset, capture } = clock;
  // Two minutes either way is an ordinary clock.
  const off = !!capture && Math.abs(capture.minutes) > 2;
  return (
    <div className={off ? "clock wrong" : "clock"} role={off ? "alert" : undefined}>
      <p>
        <strong>Time zone:</strong> {zone || "not read"}{offset !== null && ` · ${utc(offset)}`}
      </p>
      {capture && off && (
        <p>
          <strong>The clock does not agree with the network capture.</strong> This computer's times are {span(capture.minutes)}{" "}
          {capture.minutes > 0 ? "ahead of" : "behind"} it ({capture.connections.toLocaleString()} connections seen by both).
          If the capture is right, {capture.minutes > 0 ? "take that off" : "add that to"} this computer's times
          {offset !== null && `: its clock then reads like ${utc(offset + capture.minutes)}, while it is set to ${utc(offset)}`}.
        </p>
      )}
      {capture && !off && <p className="note">The clock agrees with the network capture ({capture.connections.toLocaleString()} connections).</p>}
      {!capture && <p className="note">Whether the clock was right can only be told against a network capture: none matches yet.</p>}
    </div>
  );
}

type OverviewProps = { onOpen: (source: string, filter: Filter) => void; onExecution: () => void; onError: (s: string) => void };

export function Overview({ onOpen, onExecution, onError }: OverviewProps) {
  // Row count of every table; null when the list could not be read.
  const [tables, setTables] = useState<Map<string, number> | null>();
  const [users, setUsers] = useState<string[]>([]);
  const [user, setUser] = useState("");
  // Unset until the first question with rows is found, or one is clicked.
  const [chosen, setChosen] = useState<number>();
  // Rows per question for one user; null where counting failed.
  const [counted, setCounted] = useState<{ user: string; list: (number | null)[] }>({ user: "", list: [] });
  const [row, setRow] = useState<Entry[]>();
  // Questions already looked at stay loaded, with their scroll position.
  const [visited, setVisited] = useState(new Set<number>());
  const known = useKnown();

  useEffect(() => {
    api.tables().then((list) => {
      setTables(new Map([...list, ["files", 0]]));
      if (list.some(([t]) => t === "recmd_registry_profilelist")) {
        api.facets("recmd_registry_profilelist", "User", EMPTY).then(
          (values) => setUsers(values.map(([v]) => v).filter(Boolean).sort()),
          () => setUsers([]),
        );
      }
    }, (e) => {
      setTables(null);
      onError(String(e));
    });
  }, []);

  // One request at a time, so the cards on screen are not kept waiting.
  useEffect(() => {
    if (!tables) return;
    let current = true;
    (async () => {
      for (const [i, question] of QUESTIONS.entries()) {
        let total: number | null = 0;
        try {
          for (const card of question.cards.filter((c) => tables.has(c.source))) {
            total += await countOf(card, user, tables, known);
            if (!current) return;
          }
        } catch {
          total = null; // The card itself shows the error.
        }
        if (!current) return;
        setCounted((before) => {
          const list = before.user === user ? [...before.list] : [];
          list[i] = total;
          return { user, list };
        });
        // A choice already made, by the reader or here, is never moved.
        if (total !== 0) setChosen((c) => c ?? i);
      }
      setChosen((c) => c ?? 0);
    })();
    return () => void (current = false);
  }, [tables, user, known]);

  const go = (i: number) => {
    setChosen(i);
    setRow(undefined);
    setVisited(new Set([...visited, ...(chosen === undefined ? [] : [chosen]), i]));
  };

  const counts = counted.user === user ? counted.list : [];
  // Regrouped only once everything is counted, so the list does not shift under the pointer.
  const done = QUESTIONS.every((_, i) => counts[i] !== undefined);
  const empty = done ? QUESTIONS.flatMap((_, i) => (counts[i] === 0 ? [i] : [])) : [];
  const item = (i: number) => (
    <button key={QUESTIONS[i].title} className={i === chosen ? "selected" : undefined} onClick={() => go(i)}>
      <span>{QUESTIONS[i].title}</span>
      {!!counts[i] && <span className="count">{counts[i]!.toLocaleString()}</span>}
    </button>
  );

  return (
    <section className="split">
      <SideList name="Questions">
        <label className="check who">
          User
          <select value={user} onChange={(e) => { setUser(e.target.value); setRow(undefined); }}>
            <option value="">everyone</option>
            {users.map((u) => <option key={u}>{u}</option>)}
          </select>
        </label>
        {QUESTIONS.map((_, i) => !empty.includes(i) && item(i))}
        {empty.length > 0 && (
          <details className="empty" open={(chosen !== undefined && empty.includes(chosen)) || undefined}>
            <summary>Empty ({empty.length})</summary>
            {empty.map(item)}
          </details>
        )}
      </SideList>
      <div className="stack">
        {tables !== null && (!tables || chosen === undefined) && <p role="status" className="note">Loading…</p>}
        {tables && QUESTIONS.map((question, i) => {
          if (i !== chosen && !visited.has(i)) return null;
          const cards = question.cards.filter((c) => tables.has(c.source));
          const missing = question.cards.filter((c) => !tables.has(c.source));
          return (
            <div key={question.title} className={i === chosen ? "pane answers page" : "pane answers page off"}>
              <p className="note">{question.note}</p>
              {question.title === "System" && <TimeZoneNote />}
              {cards.some((c) => HASH_TABLES.includes(c.source)) && <PasswordCheck />}
              {cards.some((c) => c.source.startsWith("pcap_")) && (
                <label className="check" title="Leaves out device discovery, vendors' update and certificate traffic, and the domains and addresses you listed. Rows that memory, the logs, a file or a password point to stay. Nothing is deleted.">
                  <input type="checkbox" checked={known.on} onChange={(e) => setKnown({ ...known, on: e.target.checked })} />
                  Hide noise
                </label>
              )}
              {cards.map((c) => <CardView key={c.title} card={c} user={user} onOpen={onOpen} onSelect={setRow} onExecution={onExecution} />)}
              {missing.length > 0 && (
                <p className="note">Not in this evidence, or not parsed: {missing.map((c) => c.title).join(", ")}.</p>
              )}
            </div>
          );
        })}
      </div>
      {row && <Detail entries={row} onClose={() => setRow(undefined)} />}
    </section>
  );
}
