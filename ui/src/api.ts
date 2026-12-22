import { invoke } from "@tauri-apps/api/core";
export { listen } from "@tauri-apps/api/event";
export { open as pick } from "@tauri-apps/plugin-dialog";

export type Page = { columns: string[]; rows: (string | null)[][]; total: number };
export type Found = { id: string; name: string; count: number };
export type Filter = { text: string; artifact: string; from: string; to: string; tagged: boolean; oldest_first?: boolean };

export const api = {
  defaultCaseFolder: () => invoke<string>("default_case_folder"),
  openCase: (folder: string) => invoke<string>("open_case", { folder }),
  scan: (evidence: string) => invoke<Found[]>("scan", { evidence }),
  run: (evidence: string, tools: string[]) => invoke<void>("run", { evidence, tools }),
  timeline: (filter: Filter, offset: number, limit: number) => invoke<Page>("timeline", { filter, offset, limit }),
  artifacts: () => invoke<string[]>("artifacts"),
  rawRow: (event: number) => invoke<[string, string | null][]>("raw_row", { event }),
  setTag: (event: number, tag: string, note: string) => invoke<void>("set_tag", { event, tag, note }),
  tables: () => invoke<[string, number][]>("tables"),
  table: (name: string, text: string, offset: number, limit: number) =>
    invoke<Page>("table", { name, text, offset, limit }),
  report: () => invoke<string>("report"),
  guiTools: () => invoke<string[]>("gui_tools"),
  openTool: (name: string) => invoke<void>("open_tool", { name }),
};
