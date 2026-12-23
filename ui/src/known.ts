// Rows left out of the tables as known-good. Only what is shown changes; nothing is deleted.
import { useSyncExternalStore } from "react";

/** rules: a folder, a full path, "name:file.exe", "domain:example.com" or "ip:203.0.113.7", one each. */
export type Known = { on: boolean; rules: string[] };

const read = (): Known => {
  try {
    const stored = JSON.parse(localStorage.getItem("knownGood") ?? "");
    const rules = Array.isArray(stored.rules) ? stored.rules.filter((r: unknown) => typeof r === "string") : [];
    return { on: stored.on === true, rules };
  } catch {
    return { on: false, rules: [] };
  }
};

let current = read();
const listeners = new Set<() => void>();
const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => void listeners.delete(listener);
};

export function setKnown(next: Known) {
  current = next;
  localStorage.setItem("knownGood", JSON.stringify(next));
  listeners.forEach((listener) => listener());
}

/** Adding a line also switches hiding on, so its effect is seen at once. */
export const addKnown = (rule: string) =>
  setKnown({ on: true, rules: current.rules.includes(rule) ? current.rules : [...current.rules, rule] });

export const useKnown = () => useSyncExternalStore(subscribe, () => current);

const PATHS = ["path", "Path", "FullPath", "ParentPath"];
const NAMES = ["name", "FileName"];
// Columns of the capture tables.
const DOMAINS = ["Names", "Query", "Host", "ServerName"];
const ADDRESSES = ["Address", "Destination", "Server"];

/** What a right-click on this cell may add to the list, as [button text, rule]. */
export function knownRules(column: string, value: string): [string, string][] {
  if (!value) return [];
  if (DOMAINS.includes(column)) {
    // A cell can list several names; each can be hidden.
    return value.split(", ").slice(0, 3).map((name): [string, string] =>
      [`Hide ${name} as known-good`, `domain:${name.replace(/:\d+$/, "").replace(/\.$/, "")}`]);
  }
  if (ADDRESSES.includes(column) && /^[0-9a-f.:]+$/i.test(value)) return [["Hide this address as known-good", `ip:${value}`]];
  if (NAMES.includes(column)) return [["Hide this name as known-good", `name:${value}`]];
  if (!PATHS.includes(column)) return [];
  if (column === "ParentPath") return [["Hide this folder as known-good", value]];
  // Some rows carry only a file name in their path column.
  if (!/[\\/]/.test(value)) return [["Hide this name as known-good", `name:${value}`]];
  const folder = value.replace(/[\\/][^\\/]*$/, "");
  const found: [string, string][] = [["Hide this path as known-good", value]];
  if (folder && folder !== value) found.push(["Hide its folder as known-good", folder]);
  return found;
}
