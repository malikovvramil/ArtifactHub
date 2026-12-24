import { invoke } from "@tauri-apps/api/core";
export { listen } from "@tauri-apps/api/event";
export { open as pick } from "@tauri-apps/plugin-dialog";

// left_out: computers missing from all computers' events, and why.
export type Page = { columns: string[]; rows: (string | null)[][]; total: number; time_columns: string[]; hidden: number; left_out: string[] };
/** The table name of every computer's events together. */
export const ALL_EVENTS = "all_events";
// One computer of the case (core/src/computers.rs); main: the case folder itself; current: open.
export type Computer = { name: string; folder: string; main: boolean; current: boolean; clock: Clock | null; error: string | null };
export type ComputerHits = { name: string; folder: string; current: boolean; hits: [string, number][]; error: string | null };
export type AppSettings = { offline: boolean; cases: string; cases_used: string; hashsets: string; rules: string };
export type Found = { id: string; name: string; count: number; optional: boolean };
export type MemoryPlugin = { id: string; name: string; group: string; quick: boolean };
export type Sample = { path: string; origin: string; sha256: string; size: number };
export type Zipped = { path: string; files: number; missing: string[] };
export type DumpKind = "file" | "program" | "memory" | "dlls" | "injected";
// off: kept in the filter bar but not applied; `clean` leaves it out.
export type Condition = { column: string; op: string; value: string; off?: boolean };
export type Group = { any: boolean; items: Rule[] };
export type Rule = Condition | Group;
export type Filter = { text: string; rule: Group; sort: string; descending: boolean; from: string; to: string; hide_known?: boolean; known?: string[] };

const TIME = /^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?)?$/;
export const validTime = (s: string) => TIME.test(s.trim());

// Half-typed times are left out until they are complete. null: switched off, or a group with nothing left.
const cleanRule = (r: Rule): Rule | null => {
  if ("items" in r) {
    const items = r.items.flatMap((item) => cleanRule(item) ?? []);
    return items.length ? { ...r, items } : null;
  }
  if (r.off) return null;
  const timed = r.op === "before" || r.op === "after" || r.op === "between";
  const parts = r.op === "between" ? r.value.split("|") : [r.value];
  const complete = parts.length === (r.op === "between" ? 2 : 1) && parts.every(validTime);
  return timed && !complete ? { ...r, value: "" } : r;
};
/** The number of rows, and (slice, artifact, event type, log channel) for each kind a slice holds. */
export type Strip = [number, [number, string, string, string][]];

export type Clock = { zone: string; offset: number | null; capture: { minutes: number; connections: number } | null };

export const clean = (f: Filter): Filter => ({
  ...f,
  from: validTime(f.from) ? f.from.trim() : "",
  to: validTime(f.to) ? f.to.trim() : "",
  rule: (cleanRule(f.rule) as Group | null) ?? { any: false, items: [] },
});

// A conversation of the capture; "http" is its TCP stream with the bodies put together.
export type Followed = { protocol: "tcp" | "udp" | "http"; number: number };
// server false: sent by the client, who opened the conversation.
export type Stream = { protocol: string; number: number; client: string; server: string; chunks: { server: boolean; hex: string }[]; truncated: boolean };

export type Kind = "file" | "user" | "value";
export type Link = { source: string; group: string; strength: "exact" | "name"; reason: string; rule: Rule; count: number };
export type Profile = { kind: Kind; value: string; facts: [string, string][]; links: Link[] };
export type Program = { name: string; sources: [string, number][]; last_run: string | null; users: string[] };

export type FileInfo = { path: string; name: string; size: number; kind: "text" | "image" | "sqlite" | "registry" | "binary"; mime: string; md5_ok: boolean | null };
export type FileText = { text: string; truncated: boolean };
// error: reading stopped before the end; the rows given were read.
export type Rows = { columns: string[]; rows: (string | null)[][]; error?: string };

export type RegValue = { name: string; kind: string; data: string; note: string };
export type RegKey = { path: string; last_written: string; subkeys: string[]; values: RegValue[]; dirty: boolean };
export type RegHit = { key: string; value: string };

export type ArchiveEntry = { name: string; size: number; modified: string; encrypted: boolean; folder: boolean };
export type Archive = { format: string; entries: ArchiveEntry[]; encrypted: boolean; note: string };

export type Finding = { severity: "high" | "medium" | "low"; reason: string; kind: string; offset: number | null; length: number; preview: string };

export type VtReport = { result: "detected" | "not detected" | "unknown"; detections: number; engines: number; name: string; scanned: number; threat: string; found: string[] };
export type MbReport = { result: "listed" | "not listed"; family: string; name: string; first_seen: string; tags: string };
export type Seen = { percent: number; when: number };

// Reputation checks (core/src/ti.rs). "threatfox" takes the abuse.ch key of MalwareBazaar.
export type TiService = "vt" | "abuseipdb" | "threatfox";
export type TiItem = { kind: string; value: string };
export type TiVerdict = "malicious" | "suspicious" | "reported" | "no detections" | "no reports" | "not listed" | "unknown";
export type TiRow = { indicator: string; kind: string; source: string; verdict: TiVerdict; score: string; details: string; checked: string };
// value: exactly what would be sent.
export type TiRequest = { kind: string; value: string; service: TiService };
export type TiPlan = {
  case: string; requests: TiRequest[]; known: number; skipped: { value: string; reason: string }[];
  skipped_total: number; left_out: number; unread: number;
};
export type TiAsked = { row: TiRow | null; error: string | null; give_up: boolean };

// The case-wide indicator list (core/src/ioc.rs). everything: also the common and private ones.
export type IocFilter = { kind: string; text: string; everything: boolean; known: string[]; sort: string; descending: boolean };
export type Indicator = {
  kind: string; value: string; count: number; tables: [string, number][];
  first_seen: string | null; last_seen: string | null; note: string;
};
export type IocPage = { built: boolean; stale: boolean; dropped: number; total: number; hidden: number; rows: Indicator[] };

/** What a password check found: accounts with a checkable hash, and how many have a password now. */
export type Checked = { accounts: number; found: number; words: number };

/** The same for a lookup on ntlm.pw; unasked: left over when the free quota ran out, for `wait` seconds. */
export type Looked = { accounts: number; found: number; asked: number; unasked: number; wait: number | null };

// Sigma rules run over the case's event logs (core/src/sigma.rs).
export type SigmaNote = { file: string; title: string; reason: string };
export type SigmaSummary = {
  folder: string; rules: number; tested: number; matched: number; hits: number; events: number;
  skipped: SigmaNote[]; partial: SigmaNote[]; idle: SigmaNote[];
};

// YARA rules run over the evidence, the case's files and its memory image (core/src/yara.rs).
export type YaraNote = { file: string; reason: string };
export type YaraSummary = {
  rules_from: string; rules_sha256: string; rules: number; rule_errors: YaraNote[]; scanned: number; bytes: number;
  too_large: number; unreadable: number; timed_out: number; skipped: YaraNote[]; problems: string[];
  matched: number; hits: number; dropped: number; seconds: number;
};

// Runs going on side by side (core/src/jobs.rs). loaded: goes up each time there is something new to show.
export type Job = {
  id: number; folder: string; computer: string; kind: "disk" | "memory" | "network" | "added"; source: string;
  state: "waiting" | "running" | "done" | "failed" | "cancelled"; line: string; loaded: number; problems: string[]; seconds: number;
};
export const active = (job: Job) => job.state === "waiting" || job.state === "running";

// What a folder of evidence holds (core/src/discover.rs). computer: which of `computers`, null when not known.
export type PlanItem = {
  path: string; name: string; kind: "disk" | "memory" | "pagefile" | "capture" | "autoruns" | "ignored";
  size: number; computer: number | null; include: boolean; note: string;
};
export type Plan = { folder: string; computers: { name: string; folder: string | null }[]; items: PlanItem[] };

export const api = {
  jobs: () => invoke<Job[]>("jobs_list"),
  jobCancel: (id: number) => invoke<void>("job_cancel", { id }),
  jobDismiss: (id: number) => invoke<void>("job_dismiss", { id }),
  planFolder: (folder: string, caseFolder: string) => invoke<Plan>("plan_folder", { folder, caseFolder }),
  // Returns the numbers of the runs, and what was ticked but left out.
  planRun: (caseFolder: string, plan: Plan, tools: string[], plugins: string[], offline: boolean) =>
    invoke<{ jobs: number[]; notes: string[] }>("plan_run", { caseFolder, plan, tools, plugins, offline }),
  settings: () => invoke<AppSettings>("get_settings"),
  saveSettings: (offline: boolean, cases: string) => invoke<AppSettings>("save_settings", { offline, cases }),
  // Every disk tool; the counts are 0, as nothing has been listed.
  toolList: () => invoke<Found[]>("tool_list"),
  // Empty rules: the bundled ones.
  yaraRun: (rules: string) => invoke<YaraSummary>("yara_run", { rules }),
  // null: no hits table in the case.
  yaraLast: () => invoke<YaraSummary | null>("yara_last"),
  computers: () => invoke<Computer[]>("case_computers"),
  // Returns the folder of the new computer; either of the two may be empty.
  addComputer: (name: string, evidence: string) => invoke<string>("add_computer", { name, evidence }),
  searchComputers: (filter: Filter) => invoke<ComputerHits[]>("search_computers", { filter: clean(filter) }),
  sigmaRun: (rules: string) => invoke<SigmaSummary>("sigma_run", { rules }),
  // null: no hits table in the case.
  sigmaLast: () => invoke<SigmaSummary | null>("sigma_last"),
  lookupPasswords: () => invoke<Looked>("lookup_passwords"),
  checkPasswords: (wordlist: string) => invoke<Checked>("check_passwords", { wordlist }),
  vtHasKey: () => invoke<boolean>("vt_has_key"),
  vtSetKey: (key: string) => invoke<void>("vt_set_key", { key }),
  vtForgetKey: () => invoke<void>("vt_forget_key"),
  // Path and SHA-256 of the unsigned files not asked about yet.
  vtPending: () => invoke<[string, string][]>("vt_pending"),
  vtCheck: (sha256: string) => invoke<VtReport>("vt_check", { sha256 }),
  vtFile: (path: string) => invoke<[string, VtReport]>("vt_file", { path }),
  // VirusTotal's page for a hash, in the examiner's browser. Needs no key.
  vtOpen: (sha256: string) => invoke<void>("vt_open", { sha256 }),
  vtOpenFile: (path: string) => invoke<void>("vt_open_file", { path }),
  mbHasKey: () => invoke<boolean>("mb_has_key"),
  mbSetKey: (key: string) => invoke<void>("mb_set_key", { key }),
  mbForgetKey: () => invoke<void>("mb_forget_key"),
  mbFile: (path: string) => invoke<[string, MbReport]>("mb_file", { path }),
  abuseHasKey: () => invoke<boolean>("abuse_has_key"),
  abuseSetKey: (key: string) => invoke<void>("abuse_set_key", { key }),
  abuseForgetKey: () => invoke<void>("abuse_forget_key"),
  // Nothing is sent by planning or reading; only tiAsk sends, one indicator to one service.
  tiPlan: (items: TiItem[], filter: IocFilter | null, services: TiService[], again: boolean) =>
    invoke<TiPlan>("ti_plan", { items, filter, services, again }),
  tiAsk: (folder: string, request: TiRequest, again: boolean) => invoke<TiAsked>("ti_ask", { folder, ...request, again }),
  tiStop: () => invoke<void>("ti_stop"),
  tiResults: (items: TiItem[]) => invoke<TiRow[][]>("ti_results", { items }),
  // The service's page in the examiner's browser; no key, the app itself sends nothing.
  tiOpen: (service: TiService, kind: string, value: string) => invoke<void>("ti_open", { service, kind, value }),
  // null: Team Cymru has no data for the file.
  mhrFile: (path: string) => invoke<[string, Seen | null]>("mhr_file", { path }),
  fileInspect: (path: string) => invoke<Finding[]>("file_inspect", { path }),
  fileCarve: (path: string, offset: number) => invoke<string>("file_carve", { path, offset }),
  // null: not a document format whose text can be read.
  fileDocument: (path: string) => invoke<string | null>("file_document", { path }),
  fileDetails: (path: string) => invoke<[string, string][]>("file_details", { path }),
  fileStrings: (path: string) => invoke<FileText>("file_strings", { path }),
  archiveList: (path: string) => invoke<Archive>("archive_list", { path }),
  // Returns the "case:..." path of the entry, ready for the viewer.
  archiveOpen: (path: string, index: number) => invoke<string>("archive_open", { path, index }),
  registryKey: (path: string, key: string) => invoke<RegKey>("registry_key", { path, key }),
  registryFind: (path: string, words: string) => invoke<RegHit[]>("registry_find", { path, words }),
  // A path is an evidence path (either slash, with or without "C:"), or "case:..." for a file the case made.
  fileInfo: (path: string) => invoke<FileInfo>("file_info", { path }),
  fileBytes: (path: string, offset: number, length: number) => invoke<ArrayBuffer>("file_bytes", { path, offset, length }),
  fileText: (path: string) => invoke<FileText>("file_text", { path }),
  sqliteTables: (path: string) => invoke<[string, number][]>("sqlite_tables", { path }),
  sqliteRows: (path: string, table: string, offset: number, limit: number) => invoke<Rows>("sqlite_rows", { path, table, offset, limit }),
  saveCopy: (path: string) => invoke<string>("save_copy", { path }),
  profile: (kind: Kind, value: string) => invoke<Profile>("profile", { kind, value }),
  programs: () => invoke<Program[]>("programs"),
  defaultCaseFolder: () => invoke<string>("default_case_folder"),
  caseExists: (folder: string) => invoke<boolean>("case_exists", { folder }),
  // create: make a new case when the folder holds none (Scan and Analyse memory).
  openCase: (folder: string, create = false) => invoke<string>("open_case", { folder, create }),
  scan: (evidence: string) => invoke<Found[]>("scan", { evidence }),
  // Files and folders outside the evidence, copied into the case under "case:added/".
  addFiles: (paths: string[]) => invoke<{ files: number; problems: string[] }>("add_files", { paths }),
  // Starts the run and returns its number; how it goes, and what failed, comes with "jobs" events.
  run: (evidence: string, tools: string[]) => invoke<number>("run", { evidence, tools }),
  // Stops the running job; the case keeps what it had.
  cancel: () => invoke<void>("cancel"),
  memoryPlugins: () => invoke<MemoryPlugin[]>("memory_plugins"),
  // Image and pagefile the open case was given; empty when it has none.
  caseMemory: () => invoke<[string, string]>("case_memory"),
  // As run, for a memory image.
  memoryRun: (image: string, pagefile: string, plugins: string[], offline: boolean) =>
    invoke<number>("memory_run", { image, pagefile, plugins, offline }),
  // The capture or Zeek logs the open case was given (empty when neither); true for Zeek logs.
  // The computer's time zone, and whether its clock agreed with a capture.
  clock: () => invoke<Clock>("case_clock"),
  casePcap: () => invoke<[string, boolean]>("case_pcap"),
  // As run, for a capture or Zeek logs.
  pcapRun: (path: string) => invoke<number>("pcap_run", { path }),
  zeekRun: (path: string) => invoke<number>("zeek_run", { path }),
  pcapFollow: (protocol: Followed["protocol"], number: number) => invoke<Stream>("pcap_follow", { protocol, number }),
  // Returns the "case:..." paths of what came out; they are also added to the samples.
  memoryDump: (kind: DumpKind, value: string) =>
    invoke<string[]>("memory_dump", { kind, value, offline: localStorage.getItem("memoryOffline") === "true" }),
  samples: () => invoke<Sample[]>("samples_list"),
  sampleAdd: (path: string) => invoke<void>("sample_add", { path }),
  sampleRemove: (path: string) => invoke<void>("sample_remove", { path }),
  samplesCollect: () => invoke<number>("samples_collect", { offline: localStorage.getItem("memoryOffline") === "true" }),
  samplesExport: () => invoke<Zipped>("samples_export"),
  samplesFolder: () => invoke<void>("samples_folder"),
  // The strip beside the timeline: the number of rows, and what each slice of them holds.
  timelineOverview: (filter: Filter, slices: number, all = false) =>
    invoke<Strip>("timeline_overview", { filter: clean(filter), slices, all }),
  page: (name: string, filter: Filter, offset: number, limit: number) =>
    invoke<Page>("page", { name, filter: clean(filter), offset, limit }),
  // find: only values containing it, of all of them; rarest: the least frequent first.
  facets: (name: string, column: string, filter: Filter, find = "", rarest = false) =>
    invoke<[string, number][]>("facets", { name, column, filter: clean(filter), find, rarest }),
  search: (filter: Filter) => invoke<[string, number][]>("search", { filter: clean(filter) }),
  export: (name: string, filter: Filter) => invoke<[string, number]>("export", { name, filter: clean(filter) }),
  // folder: the computer the event is from, when not the open one.
  rawRow: (event: number, folder?: string) => invoke<[string, string | null][]>("raw_row", { event, folder }),
  scriptText: (block: string, process: string, computer: string) => invoke<string>("script_text", { block, process, computer }),
  setTag: (event: number, tag: string, note: string, folder?: string) => invoke<void>("set_tag", { event, tag, note, folder }),
  tables: () => invoke<[string, number][]>("tables"),
  iocBuild: () => invoke<number>("ioc_build"),
  iocPage: (filter: IocFilter, offset: number, limit: number) => invoke<IocPage>("ioc_page", { filter, offset, limit }),
  iocExport: (filter: IocFilter) => invoke<[string, number]>("ioc_export", { filter }),
  report: () => invoke<string>("report"),
  guiTools: () => invoke<string[]>("gui_tools"),
  openTool: (name: string) => invoke<void>("open_tool", { name }),
};
