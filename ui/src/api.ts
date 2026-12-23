import { invoke } from "@tauri-apps/api/core";
export { listen } from "@tauri-apps/api/event";
export { open as pick } from "@tauri-apps/plugin-dialog";

export type Page = { columns: string[]; rows: (string | null)[][]; total: number; time_columns: string[]; hidden: number };
export type Found = { id: string; name: string; count: number; optional: boolean };
export type MemoryPlugin = { id: string; name: string; group: string; quick: boolean };
export type Sample = { path: string; origin: string; sha256: string; size: number };
export type Zipped = { path: string; files: number; missing: string[] };
export type DumpKind = "file" | "program" | "memory" | "dlls" | "injected";
export type Condition = { column: string; op: string; value: string };
export type Group = { any: boolean; items: Rule[] };
export type Rule = Condition | Group;
export type Filter = { text: string; rule: Group; sort: string; descending: boolean; from: string; to: string; hide_known?: boolean; known?: string[] };

const TIME = /^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?)?$/;
export const validTime = (s: string) => TIME.test(s.trim());

// Half-typed times are left out until they are complete.
const cleanRule = (r: Rule): Rule => {
  if ("items" in r) return { ...r, items: r.items.map(cleanRule) };
  const timed = r.op === "before" || r.op === "after" || r.op === "between";
  const parts = r.op === "between" ? r.value.split("|") : [r.value];
  const complete = parts.length === (r.op === "between" ? 2 : 1) && parts.every(validTime);
  return timed && !complete ? { ...r, value: "" } : r;
};
export const clean = (f: Filter): Filter => ({
  ...f,
  from: validTime(f.from) ? f.from.trim() : "",
  to: validTime(f.to) ? f.to.trim() : "",
  rule: cleanRule(f.rule) as Group,
});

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

export const api = {
  vtHasKey: () => invoke<boolean>("vt_has_key"),
  vtSetKey: (key: string) => invoke<void>("vt_set_key", { key }),
  vtForgetKey: () => invoke<void>("vt_forget_key"),
  // Path and SHA-256 of the unsigned files not asked about yet.
  vtPending: () => invoke<[string, string][]>("vt_pending"),
  vtCheck: (sha256: string) => invoke<VtReport>("vt_check", { sha256 }),
  vtFile: (path: string) => invoke<[string, VtReport]>("vt_file", { path }),
  mbHasKey: () => invoke<boolean>("mb_has_key"),
  mbSetKey: (key: string) => invoke<void>("mb_set_key", { key }),
  mbForgetKey: () => invoke<void>("mb_forget_key"),
  mbFile: (path: string) => invoke<[string, MbReport]>("mb_file", { path }),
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
  // create: make a new case when the folder holds none (Scan and Analyse memory).
  openCase: (folder: string, create = false) => invoke<string>("open_case", { folder, create }),
  scan: (evidence: string) => invoke<Found[]>("scan", { evidence }),
  // Returns what failed or was skipped; empty when everything ran.
  run: (evidence: string, tools: string[]) => invoke<string[]>("run", { evidence, tools }),
  // Stops the running job; the case keeps what it had.
  cancel: () => invoke<void>("cancel"),
  memoryPlugins: () => invoke<MemoryPlugin[]>("memory_plugins"),
  // Image and pagefile the open case was given; empty when it has none.
  caseMemory: () => invoke<[string, string]>("case_memory"),
  // Returns the plugins that failed.
  memoryRun: (image: string, pagefile: string, plugins: string[], offline: boolean) =>
    invoke<string[]>("memory_run", { image, pagefile, plugins, offline }),
  // Returns the "case:..." paths of what came out; they are also added to the samples.
  memoryDump: (kind: DumpKind, value: string) =>
    invoke<string[]>("memory_dump", { kind, value, offline: localStorage.getItem("memoryOffline") === "true" }),
  samples: () => invoke<Sample[]>("samples_list"),
  sampleAdd: (path: string) => invoke<void>("sample_add", { path }),
  sampleRemove: (path: string) => invoke<void>("sample_remove", { path }),
  samplesCollect: () => invoke<number>("samples_collect", { offline: localStorage.getItem("memoryOffline") === "true" }),
  samplesExport: () => invoke<Zipped>("samples_export"),
  samplesFolder: () => invoke<void>("samples_folder"),
  page: (name: string, filter: Filter, offset: number, limit: number) =>
    invoke<Page>("page", { name, filter: clean(filter), offset, limit }),
  facets: (name: string, column: string, filter: Filter) =>
    invoke<[string, number][]>("facets", { name, column, filter: clean(filter) }),
  search: (filter: Filter) => invoke<[string, number][]>("search", { filter: clean(filter) }),
  export: (name: string, filter: Filter) => invoke<[string, number]>("export", { name, filter: clean(filter) }),
  rawRow: (event: number) => invoke<[string, string | null][]>("raw_row", { event }),
  setTag: (event: number, tag: string, note: string) => invoke<void>("set_tag", { event, tag, note }),
  tables: () => invoke<[string, number][]>("tables"),
  report: () => invoke<string>("report"),
  guiTools: () => invoke<string[]>("gui_tools"),
  openTool: (name: string) => invoke<void>("open_tool", { name }),
};
