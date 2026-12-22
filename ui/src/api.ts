import { invoke } from "@tauri-apps/api/core";
export { listen } from "@tauri-apps/api/event";
export { open as pick } from "@tauri-apps/plugin-dialog";

export type Page = { columns: string[]; rows: (string | null)[][]; total: number };
export type Found = { id: string; name: string; count: number };
export type Condition = { column: string; op: string; value: string };
export type Group = { any: boolean; items: Rule[] };
export type Rule = Condition | Group;
export type Filter = { text: string; rule: Group; sort: string; descending: boolean };

export const api = {
  defaultCaseFolder: () => invoke<string>("default_case_folder"),
  openCase: (folder: string) => invoke<string>("open_case", { folder }),
  scan: (evidence: string) => invoke<Found[]>("scan", { evidence }),
  run: (evidence: string, tools: string[]) => invoke<void>("run", { evidence, tools }),
  page: (name: string, filter: Filter, offset: number, limit: number) =>
    invoke<Page>("page", { name, filter, offset, limit }),
  facets: (name: string, column: string, filter: Filter) => invoke<[string, number][]>("facets", { name, column, filter }),
  search: (text: string) => invoke<[string, number][]>("search", { text }),
  rawRow: (event: number) => invoke<[string, string | null][]>("raw_row", { event }),
  setTag: (event: number, tag: string, note: string) => invoke<void>("set_tag", { event, tag, note }),
  tables: () => invoke<[string, number][]>("tables"),
  report: () => invoke<string>("report"),
  guiTools: () => invoke<string[]>("gui_tools"),
  openTool: (name: string) => invoke<void>("open_tool", { name }),
};
