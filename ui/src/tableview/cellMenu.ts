// The right-click menu of a cell, and the two rules it shares with the rest of the table.
import { useContext } from "react";
import { api, type DumpKind, type Filter, type Rule } from "../api";
import { Around, Computers, DecodeValue, FollowStream, OpenFile, SearchEverywhere, Trace, ViewText } from "../context";
import { isLocalColumn, isTime, markUtc, useTime } from "../time";
import { traceAs } from "../trace";
import { EMPTY } from "../FilterBar";
import { addKnown, knownRules } from "../known";
import { checkOne, indicatorIn } from "../ti";
import { follows } from "../StreamView";
import { readable, scriptOf, SCRIPTS } from "../ScriptView";
import type { MenuEntry } from "../Menu";

/** How far to each side "Surrounding events" looks, in seconds. */
const SPANS: [string, number][] = [["±1 s", 1], ["±5 s", 5], ["±1 min", 60], ["±5 min", 300], ["±15 min", 900], ["±1 h", 3600]];

export type Clicked = { x: number; y: number; column: string; value: string; file: string | null; row: Record<string, string> };

// These cells hold only a piece of the text (query.rs `page`), so nothing filters or copies them.
export const cut = (source: string, column: string) =>
  (source === SCRIPTS && column === "Script") || ((source === "content" || source === "added_files" || source === "database_rows") && column === "text");

export const condition = (column: string, op: string, value: string): Rule =>
  ({ column, op: value === "" ? (op === "is" ? "is empty" : "is not empty") : op, value });

/** What can be taken out of memory for the row under the pointer. */
const dumps = (source: string, row: Record<string, string>): [string, DumpKind, string][] => {
  if (!source.startsWith("mem_")) return [];
  if (source === "mem_filescan") return /^0x[0-9a-f]+$/i.test(row.Offset ?? "") ? [["This file", "file", row.Offset]] : [];
  const pid = row.PID ?? "";
  if (!/^\d+$/.test(pid) || pid === "0") return [];
  return [
    [`Program of PID ${pid}`, "program", pid],
    [`Injected code of PID ${pid}`, "injected", pid],
    [`DLLs of PID ${pid}`, "dlls", pid],
    [`All memory of PID ${pid}`, "memory", pid],
  ];
};

/** Only the time range around a UTC time, and how far to each side. */
const rangeAround = (utc: string, seconds: number): Filter => {
  const at = Date.parse(utc.slice(0, 19).replace(" ", "T") + "Z");
  const stamp = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace("T", " ");
  return { ...EMPTY, from: stamp(at - seconds * 1000), to: stamp(at + seconds * 1000) };
};

type Table = {
  source: string;
  columns?: string[];
  /** The list over all computers. */
  combined: boolean;
  /** Known-good rows can be hidden in this table. */
  judged: boolean;
  time: ReturnType<typeof useTime>;
  change: (f: Filter) => void;
  where: (column: string, op: string, value: string) => void;
  showValues: (column: string) => void;
  closePanels: () => void;
  clearMarks: () => void;
  setLook: (id: number) => void;
  setOnline: (online: { file?: string }) => void;
  keepSample: (path: string) => void;
  dump: (kind: DumpKind, value: string) => void;
  onError: (s: string) => void;
};

/** The entries of the menu for the cell that was right-clicked. */
export function useCellMenu({ source, columns, combined, judged, time, change, where, showValues, closePanels, clearMarks, setLook, setOnline, keepSample, dump, onError }: Table) {
  const search = useContext(SearchEverywhere);
  const trace = useContext(Trace);
  const openFile = useContext(OpenFile);
  const decode = useContext(DecodeValue);
  const followStream = useContext(FollowStream);
  const view = useContext(ViewText);
  const around = useContext(Around);
  const computers = useContext(Computers);

  // Menu leaves out submenus with nothing in them.
  return ({ column, value, file, row }: Clicked): MenuEntry[] => {
    const whole = !cut(source, column);
    // A row of another computer: what looks into the open one's files is not offered for it.
    const elsewhere = combined && !computers.list.find((c) => c.name === row.computer)?.current;
    const traced = elsewhere ? null : traceAs(column, value);
    const shownValue = time.show(value, column);
    const pcap = source.startsWith("pcap_");
    const wireshark = pcap ? row.WiresharkFilter : undefined;
    const script = source === SCRIPTS ? scriptOf(row) : undefined;
    const sha = Object.entries(row).find(([name, v]) => /^sha_?256$/i.test(name) && /^[0-9a-f]{64}$/i.test(v ?? ""))?.[1];
    // An address, domain, URL or hash in the cell itself; else the row's or the file's hash.
    const found = indicatorIn(value);
    const onVirusTotal = found ? () => api.tiOpen("vt", found.kind, found.value)
      : sha ? () => api.vtOpen(sha) : file && !elsewhere ? () => api.vtOpenFile(file) : undefined;
    // The time in the clicked cell, or else the row's first.
    const moment = [column, ...(columns ?? [])].filter((c) => !isLocalColumn(c)).map((c) => row[c]).find((v) => v && isTime(v));
    const copy = (text: string) => void navigator.clipboard.writeText(text);
    return [
      whole && { label: "Apply as Filter", items: [
        { label: "Is", run: () => where(column, "is", value) },
        { label: "Is not", run: () => where(column, "is not", value) },
        value !== "" && { label: "Contains", run: () => where(column, "contains", value) },
        value !== "" && { label: "Does not contain", run: () => where(column, "does not contain", value) },
      ] },
      { label: "Look up", items: [
        value !== "" && { label: "Find everywhere", run: () => search(value) },
        traced && { label: "Trace across all tools", run: () => trace(traced.kind, traced.value) },
        value !== "" && { label: "Decode", run: () => decode(markUtc(value, column)) },
        !!found && { label: "Check reputation", title: "Sends only this value to the services you have a key for",
          run: () => { closePanels(); clearMarks(); setLook(checkOne(found)); } },
        !!onVirusTotal && { label: "Open on VirusTotal", title: found ? "Opens in your browser" : "Opens in your browser with the file's hash only",
          run: () => void onVirusTotal().catch((e) => onError(String(e))) },
        found?.kind === "ip" && { label: "Open on AbuseIPDB", title: "Opens in your browser",
          run: () => void api.tiOpen("abuseipdb", found.kind, found.value).catch((e) => onError(String(e))) },
      ] },
      { label: "Copy", items: [
        value !== "" && { label: "Value", run: () => copy(shownValue) },
        value !== "" && shownValue !== value && { label: "Original UTC value", run: () => copy(value) },
        !!wireshark && { label: "Wireshark filter", run: () => copy(wireshark) },
      ] },
      !!file && !elsewhere && { label: "File", items: [
        { label: "Open", run: () => openFile(file) },
        { label: "Check online", title: "Sends the file's hash only", run: () => { closePanels(); setOnline({ file }); } },
        { label: "Add to Samples", run: () => keepSample(file) },
      ] },
      "-",
      { label: "Dump from memory", items: dumps(source, row).map(([label, kind, what]) => ({ label, run: () => dump(kind, what) })) },
      { label: "Follow stream", items: (pcap ? follows(row) : []).map(([label, what]) => (
        { label: label.replace(/^Follow /, ""), run: () => followStream(what) })) },
      !!moment && { label: "Surrounding events", items: SPANS.map(([label, seconds]) => (
        // Over all computers the moment is shown in the same list, not in the open computer's.
        { label, run: () => (combined ? change(rangeAround(moment, seconds)) : around(moment, seconds)) })) },
      "-",
      { label: "Hide as known-good", items: (judged ? knownRules(column, value) : []).map(([label, rule]) => (
        { label: label.replace(/^Hide (.*) as known-good$/, "$1").replace(/^(this|its) /, (word) => word[0].toUpperCase() + word.slice(1)), run: () => addKnown(rule) })) },
      script && { label: "View script", run: () => view(script) },
      value.length > 300 && { label: "View full value", run: () => view({ title: column, text: readable(value) }) },
      whole && { label: "All values in this column", run: () => showValues(column) },
    ];
  };
}
