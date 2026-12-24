import { useContext, useEffect, useRef, useState } from "react";
import { ALL_EVENTS, api, type DumpKind, type Filter, type Page, type Rule } from "./api";
import { Around, Computers, DecodeValue, FollowStream, OpenFile, SearchEverywhere, Trace, ViewText } from "./context";
import { isLocalColumn, isTime, markUtc, useTime } from "./time";
import { filePath, traceAs } from "./trace";
import { Detail } from "./Detail";
import { EMPTY, FilterBar } from "./FilterBar";
import { addKnown, knownRules, setKnown, useKnown } from "./known";
import { useVt } from "./vt";
import { checkOne, indicatorIn, useTiVersion } from "./ti";
import { ReputationPanel } from "./Reputation";
import { Online } from "./Online";
import { follows } from "./StreamView";
import { readable, scriptOf, SCRIPTS } from "./ScriptView";
import { Minimap, SLICES } from "./Minimap";
import { arrange, DataTable, Layer, useLayout, type Column } from "./DataTable";
import { Menu, MenuButton, type MenuEntry } from "./Menu";
import { HASH_TABLES, PasswordCheck, useChecked } from "./Passwords";

const SIZES = [100, 200, 500, 1000, 5000];
/** How far to each side "Surrounding events" looks, in seconds. */
const SPANS: [string, number][] = [["±1 s", 1], ["±5 s", 5], ["±1 min", 60], ["±5 min", 300], ["±15 min", 900], ["±1 h", 3600]];
/** The most values the database counts for one column (query.rs `facets`). */
const VALUES = 200;

const comparesTime = (r: Rule): boolean =>
  "items" in r ? r.items.some(comparesTime) : ["before", "after", "between"].includes(r.op);

/** Cell tooltip; an e-mail body or a message would otherwise cover the screen. */
export const tip = (value: string | null) => (value && value.length > 300 ? `${value.slice(0, 300)}…` : value ?? "");

// What each table looked like when it was last left.
const views = new Map<string, { filter: Filter; offset: number }>();
const used = new WeakSet<object>();
export const forgetViews = () => views.clear();

const stored = <T,>(key: string, fallback: T): T => {
  try {
    return JSON.parse(localStorage.getItem(key) ?? "") as T;
  } catch {
    return fallback;
  }
};
const keep = (key: string, value: unknown) => localStorage.setItem(key, JSON.stringify(value));

type Props = {
  source: string;
  initial?: Partial<Filter>;
  hide?: string[];
  /** Rules applied on top of the user's filter, without appearing in the filter bar. */
  extra?: Rule[];
  onError: (s: string) => void;
  /** `row` is the one picked last; `marked` holds every marked row (Ctrl and Shift + click), in table order. */
  onSelect?: (row: Record<string, string>, set: (f: Filter) => void, reload: () => void, marked: Record<string, string>[]) => void;
  /** The selection was cleared: Esc, or other rows arrived. */
  onDeselect?: () => void;
  /** A class to add to a row. */
  rowClass?: (row: Record<string, string>) => string | undefined;
  /** The timeline only: shows the coloured strip of the whole list, with this as its tooltip. */
  minimap?: string;
  /** Controls of its own at the end of the toolbar's row. */
  toolbar?: React.ReactNode;
  /** Entries of the screen's own in the View and Export menus. */
  viewItems?: MenuEntry[];
  exportItems?: MenuEntry[];
  /** The View button or one of its entries was clicked. */
  onViewClick?: () => void;
  /** A full-width line of the toolbar, for saying what `extra` leaves out. */
  notice?: React.ReactNode;
};
type Clicked = { x: number; y: number; column: string; value: string; file: string | null; row: Record<string, string> };
/** The Values panel. */
type Facets = { column: string; find: string; rarest: boolean; ticked: string[] };
/** Marked rows of the page; `from` is where a Shift+click range starts. */
type Marks = { rows: number[]; from?: number; last?: number };
const NONE: Marks = { rows: [] };

/** A filterable, sortable, paged view of one table; the database does the work. */
export function DataView({ source, initial, hide = [], extra, onError, onSelect, onDeselect, rowClass, minimap, toolbar, viewItems = [], exportItems = [], onViewClick, notice }: Props) {
  const fresh = initial && !used.has(initial);
  const [filter, setFilter] = useState<Filter>(() => (fresh ? { ...EMPTY, ...initial } : views.get(source)?.filter ?? { ...EMPTY, ...initial }));
  const [offset, setOffset] = useState(() => (fresh ? 0 : views.get(source)?.offset ?? 0));
  const [size, setSize] = useState(() => stored("pageSize", 200));
  const [data, setData] = useState<Page | null>(null);
  const [version, setVersion] = useState(0);
  const [busy, setBusy] = useState(true);
  const [marks, setMarks] = useState<Marks>(NONE);
  const [menu, setMenu] = useState<Clicked>();
  const [facets, setFacets] = useState<Facets>();
  const [values, setValues] = useState<[string, number][]>();
  const layout = useLayout(source);
  const [hideEmpty, setHideEmpty] = useState(() => stored("hideEmpty", true));
  const [choosing, setChoosing] = useState(false);
  // What the last export, sample or dump said, with the files a dump made.
  const [message, setMessage] = useState<{ text: string; files?: string[] }>();
  const [exporting, setExporting] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const grid = useRef<HTMLDivElement>(null);
  // A row asked for on a page that is still to be loaded.
  const wanted = useRef<number>(undefined);
  const search = useContext(SearchEverywhere);
  const trace = useContext(Trace);
  const openFile = useContext(OpenFile);
  const decode = useContext(DecodeValue);
  const followStream = useContext(FollowStream);
  const view = useContext(ViewText);
  const around = useContext(Around);
  const computers = useContext(Computers);
  const combined = source === ALL_EVENTS;
  const time = useTime();
  const known = useKnown();
  // These are always shown whole (see known.rs), so nothing offers to hide in them.
  const judged = !combined && !/^(jobs$|hidden_content$|file_hashes$|online_hashes$|virustotal$|ti_results$|mhr_hashes$|bazaar_hashes$|lecmd|jlecmd|pcap_info$|pcap_processes$|pcap_files$|pcap_hosts$|pcap_credentials$|pcap_certificates$|pcap_notices$|pcap_talkers$|sigma_hits$|yara_hits$)/.test(source);
  const [online, setOnline] = useState<{ file?: string }>();
  const answered = useVt().done;
  // New answers change what this table holds.
  const kept = useTiVersion();
  const fed = source === "virustotal" ? answered : source === "ti_results" ? kept : 0;
  // The reputation panel, about one value.
  const [look, setLook] = useState<number>();
  // So does the end of a password check.
  const hashes = HASH_TABLES.includes(source);
  const checked = useChecked();
  const cracked = hashes ? checked : 0;
  const [listed, setListed] = useState<string>();
  const [applied, setApplied] = useState({ source, extra, known });
  // Other rows are hidden now, so the page, counts and export note no longer hold.
  if (applied.source !== source || applied.extra !== extra || applied.known !== known) {
    // The rows of another list must not be taken for this one's while it loads.
    if (applied.source !== source) {
      setData(null);
      setMarks(NONE);
    }
    setApplied({ source, extra, known });
    setListed(undefined);
    setOffset(0);
    setFacets(undefined);
    setMessage(undefined);
  }
  const full = (f: Filter): Filter => ({
    ...(extra ? { ...f, rule: { any: false, items: [f.rule, ...extra] } } : f),
    hide_known: judged && known.on,
    known: known.rules,
  });

  useEffect(() => {
    if (initial) used.add(initial);
  }, []);
  useEffect(() => void views.set(source, { filter, offset }), [source, filter, offset]);

  const change = (f: Filter) => {
    setFilter(f);
    setOffset(0);
    setFacets(undefined);
    setMessage(undefined);
  };

  const deselected = useRef(onDeselect);
  deselected.current = onDeselect;
  const clearMarks = () => {
    setMarks(NONE);
    deselected.current?.();
  };

  useEffect(() => {
    let current = true;
    setBusy(true);
    const timer = setTimeout(() => {
      api.page(source, full(filter), offset, size).then(
        (p) => {
          if (!current) return;
          // The list can have shrunk under a remembered page.
          if (p.total > 0 && offset >= p.total) return setOffset(0);
          setData(p);
          const index = wanted.current;
          wanted.current = undefined;
          // Once the new rows are on screen.
          if (index !== undefined) requestAnimationFrame(() => showRow(index));
          setBusy(false);
          clearMarks();
          onError("");
        },
        (e) => {
          if (!current) return;
          setBusy(false);
          onError(String(e));
        },
      );
    }, 250);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [source, filter, extra, known, offset, size, version, fed, cracked]);

  // Esc closes what is open; Ctrl+F goes to the search box of the view on screen.
  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      if (!root.current || getComputedStyle(root.current).visibility !== "visible") return;
      if (e.key === "Escape") {
        // In a text area, such as the known list, closing the panel would throw the typed text away.
        if (e.target instanceof HTMLTextAreaElement) return;
        setMenu(undefined);
        setFacets(undefined);
        setChoosing(false);
        setListed(undefined);
        clearMarks();
        setOnline(undefined);
        setLook(undefined);
      } else if (e.ctrlKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        root.current.querySelector<HTMLInputElement>(".search")?.focus();
      }
    };
    window.addEventListener("keydown", press);
    return () => window.removeEventListener("keydown", press);
  }, []);

  const condition = (column: string, op: string, value: string): Rule =>
    ({ column, op: value === "" ? (op === "is" ? "is empty" : "is not empty") : op, value });
  const add = (...rules: Rule[]) =>
    change({
      ...filter,
      rule: { any: false, items: [...(filter.rule.any && filter.rule.items.length ? [filter.rule] : filter.rule.items), ...rules] },
    });
  const where = (column: string, op: string, value: string) => add(condition(column, op, value));

  // One side panel at a time: together they would leave no room for the rows.
  const closePanels = () => {
    setChoosing(false);
    setListed(undefined);
    setFacets(undefined);
    setOnline(undefined);
    setLook(undefined);
  };
  const showValues = (column: string) => {
    closePanels();
    setValues(undefined);
    setFacets({ column, find: "", rarest: false, ticked: [] });
  };
  useEffect(() => {
    if (!facets) return;
    let current = true;
    // A short wait, so that typing in the search box does not ask for every letter.
    const timer = setTimeout(() => {
      api.facets(source, facets.column, full(filter), facets.find, facets.rarest).then(
        (found) => current && setValues(found),
        (e) => current && onError(String(e)),
      );
    }, 200);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [source, facets?.column, facets?.find, facets?.rarest, filter, extra, known, version, fed]);

  const tick = (value: string, on: boolean) =>
    setFacets((f) => f && { ...f, ticked: on ? [...f.ticked, value] : f.ticked.filter((v) => v !== value) });
  const applyTicked = (exclude: boolean) => {
    if (!facets) return;
    const { column, ticked } = facets;
    // "is one of" splits at | and trims, so such values, and the empty one, get a condition each.
    if (ticked.every((v) => v !== "" && v === v.trim() && !v.includes("|")))
      add({ column, op: exclude ? "is not one of" : "is one of", value: ticked.join("|") });
    else if (exclude) add(...ticked.map((v) => condition(column, "is not", v)));
    else add({ any: true, items: ticked.map((v) => condition(column, "is", v)) });
  };

  const rowOf = (row: (string | null)[]) => Object.fromEntries((data?.columns ?? []).map((c, i) => [c, row[i] ?? ""]));

  // Click picks one row, Ctrl+click adds or drops one, Shift+click marks a range.
  const select = (r: number, keys: { ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }) => {
    if (!data) return;
    const toggling = keys.ctrlKey || keys.metaKey;
    let rows = [r];
    let from = r;
    let last: number | undefined = r;
    if (keys.shiftKey && marks.from !== undefined) {
      from = marks.from;
      const range = Array.from({ length: Math.abs(r - from) + 1 }, (_, i) => Math.min(r, from) + i);
      rows = toggling ? [...new Set([...marks.rows, ...range])] : range;
    } else if (toggling && marks.rows.includes(r)) {
      rows = marks.rows.filter((n) => n !== r);
      last = marks.last === r ? rows[rows.length - 1] : marks.last;
    } else if (toggling) rows = [...marks.rows, r];
    rows.sort((a, b) => a - b);
    setMarks({ rows, from, last });
    // A screen with its own row panel: the two side by side would leave no room for the rows.
    if (onSelect) closePanels();
    if (last === undefined) return onDeselect?.();
    onSelect?.(rowOf(data.rows[last]), change, () => setVersion((v) => v + 1), rows.map((n) => rowOf(data.rows[n])));
  };

  // In the Files table every row is a file, whichever cell was clicked.
  const fileOfRow = (row: (string | null)[]) => (source === "files" && row[data?.columns.indexOf("path") ?? -1]) || null;

  const sort = (column: string) =>
    change({ ...filter, sort: column, descending: filter.sort === column ? !filter.descending : column === "ts_utc" });

  const dump = (kind: DumpKind, value: string) => {
    setMessage({ text: "Dumping from the memory image…" });
    api.memoryDump(kind, value).then(
      (files) => setMessage({ text: `${files.length} file${files.length === 1 ? "" : "s"} dumped and added to Samples.`, files }),
      (e) => {
        setMessage(undefined);
        onError(String(e));
      },
    );
  };

  const keepSample = (path: string) => {
    api.sampleAdd(path).then(
      () => setMessage({ text: `Added to Samples: ${path}` }),
      (e) => onError(String(e)),
    );
  };

  /** What can be taken out of memory for the row under the pointer. */
  const dumps = (row: Record<string, string>): [string, DumpKind, string][] => {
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

  const exportAll = () => {
    setMessage({ text: "Exporting…" });
    setExporting(true);
    api.export(source, full(filter)).then(
      ([path, rows]) => {
        const left = known.on && data?.hidden ? `; ${data.hidden.toLocaleString()} known-good rows left out` : "";
        setMessage({ text: `${rows.toLocaleString()} rows saved to ${path}${left}` });
      },
      (e) => {
        setMessage(undefined);
        onError(String(e));
      },
    ).finally(() => setExporting(false));
  };

  // These cells hold only a piece of the text (query.rs `page`), so nothing filters or copies them.
  const cut = (column: string) =>
    (source === SCRIPTS && column === "Script") || ((source === "content" || source === "added_files" || source === "database_rows") && column === "text");

  /** Only the time range around a UTC time, and how far to each side. */
  const rangeAround = (utc: string, seconds: number): Filter => {
    const at = Date.parse(utc.slice(0, 19).replace(" ", "T") + "Z");
    const stamp = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace("T", " ");
    return { ...EMPTY, from: stamp(at - seconds * 1000), to: stamp(at + seconds * 1000) };
  };

  const openMenu = (x: number, y: number, column: string, row: (string | null)[]) => {
    if (!data) return;
    const value = cut(column) ? "" : row[data.columns.indexOf(column)] ?? "";
    setMenu({ x, y, column, value, file: fileOfRow(row) ?? filePath(column, value), row: rowOf(row) });
  };

  // Menu leaves out submenus with nothing in them.
  const cellMenu = ({ column, value, file, row }: Clicked): MenuEntry[] => {
    const whole = !cut(column);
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
    const moment = [column, ...(data?.columns ?? [])].filter((c) => !isLocalColumn(c)).map((c) => row[c]).find((v) => v && isTime(v));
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
      { label: "Dump from memory", items: dumps(row).map(([label, kind, what]) => ({ label, run: () => dump(kind, what) })) },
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

  // "Score" only orders these tables; it says nothing to read.
  const unseen = /^(mem_links|mem_remote|pcap_remote|pcap_talkers)$/.test(source) ? [...hide, "Score"] : hide;
  const all = (data?.columns ?? []).map((c, i) => [c, i] as const).filter(([c]) => !unseen.includes(c));
  // The timeline keeps its few columns, so user and tag never come and go.
  const empty = hideEmpty && source !== "events" && !combined && data && data.rows.length > 0 ? all.filter(([, i]) => data.rows.every((r) => !r[i])) : [];
  const columns: Column<(string | null)[]>[] = all.filter(([, i]) => !empty.some(([, at]) => at === i)).map(([c, i]) => ({
    id: c,
    // A column of times is shown whole: half a time misleads.
    className: data && data.rows.some((r) => r[i]) && data.rows.every((r) => !r[i] || isTime(r[i]!)) ? "when" : undefined,
    head: (
      <>
        <button className="head" onClick={() => sort(c)} title="Sort">
          {c}{filter.sort === c ? (filter.descending ? " ↓" : " ↑") : ""}
        </button>
        {!cut(c) && (
          <button className="head" aria-label={`Values of ${c}`} title="Values and counts" onClick={() => showValues(c)}>▾</button>
        )}
        {data && time.tag(c, data.rows.map((r) => r[i])) && (
          <span className="zone" title="Times in this column are shown in this zone">{time.zone}</span>
        )}
      </>
    ),
    cell: (row) => time.show(row[i], c),
    td: (row) => ({
      title: tip(time.show(row[i], c)),
      onContextMenu: (e) => {
        e.preventDefault();
        openMenu(e.clientX, e.clientY, c, row);
      },
    }),
  }));
  // The Columns panel lists them in the order the table shows them.
  const listedColumns = arrange(all.map(([c]) => c), layout.order).flatMap((name) => all.filter(([c]) => c === name));
  const total = data?.total ?? 0;
  const showRow = (index: number) => {
    const line = grid.current?.querySelectorAll("tbody tr")[index - offset];
    line?.scrollIntoView({ block: "center" });
  };
  const jump = (index: number) => {
    const start = Math.floor(index / size) * size;
    if (index >= offset && index < offset + (data?.rows.length ?? 0)) return showRow(index);
    wanted.current = index;
    setOffset(start);
  };
  const marked = new Set(marks.rows);
  const last = Math.max(0, Math.floor((total - 1) / size) * size);
  const keepEmpty = (on: boolean) => {
    setHideEmpty(on);
    keep("hideEmpty", on);
  };
  const viewMenu: MenuEntry[] = [
    { label: "Columns…", checked: choosing, run: () => { closePanels(); setChoosing(!choosing); } },
    source !== "events" && !combined && { label: "Hide empty columns", checked: hideEmpty, keepOpen: true, run: () => keepEmpty(!hideEmpty) },
    ...viewItems,
    judged && {
      label: source.startsWith("pcap_") ? "Hide noise" : "Hide known-good",
      checked: known.on,
      keepOpen: true,
      title: source.startsWith("pcap_")
        ? "Leaves out device discovery, vendors' update and certificate traffic, and the domains and addresses you listed. Rows that memory, the logs, a file or a password point to stay. Nothing is deleted."
        : "Leaves out Windows' own component folders, everyday network traffic and what you listed. Nothing is deleted.",
      run: () => setKnown({ ...known, on: !known.on }),
    },
    judged && {
      label: "Known list…",
      checked: listed !== undefined,
      run: () => { closePanels(); setListed(listed === undefined ? known.rules.join("\n") : undefined); },
    },
  ];

  return (
    <div className="main" ref={root}>
      <div className="toolbar">
        <FilterBar source={source} columns={data?.columns ?? []} filter={filter} onChange={change}>
          <span style={{ display: "contents" }} onClickCapture={onViewClick}>
            <MenuButton label="View ▾" title="Columns and what the table leaves out" items={viewMenu} />
          </span>
          <MenuButton label="Export ▾" title="Save rows to a file" items={[
            { label: "Export CSV", title: "Every row that matches the filter", disabled: !total || exporting, run: exportAll },
            ...exportItems,
          ]} />
          {/^(files|file_hashes|online_hashes|virustotal|mhr_hashes|bazaar_hashes)$/.test(source) && (
            <button aria-expanded={!!online} title="VirusTotal, MalwareBazaar and Team Cymru; only file hashes are sent"
              onClick={() => { closePanels(); setOnline(online ? undefined : {}); }}>Online checks</button>
          )}
          {toolbar}
        </FilterBar>
        {notice}
        {!!data?.left_out.length && (
          <p className="error full" role="alert">Rows are missing. Not read: {data.left_out.join("; ")}</p>
        )}
        {hashes && <PasswordCheck />}
        {(filter.from || filter.to) && data && (
          <p className="note full">
            {data.time_columns.length ? `Time range checks: ${data.time_columns.join(", ")} (UTC unless a column says local)` : "This table has no time column."}
            {!time.utc && data.time_columns.length > 0 && ` Enter From and To in UTC, not in ${time.zone}.`}
          </p>
        )}
        {!time.utc && !filter.from && !filter.to && comparesTime(filter.rule) && (
          <p className="note full">Times typed in conditions are UTC, not {time.zone}.</p>
        )}
        {known.on && data && data.hidden > 0 && (
          <p className="note full" role="status">
            {data.hidden.toLocaleString()} matching rows are hidden as {source.startsWith("pcap_") ? "noise" : "known-good"}. Nothing is deleted ·{" "}
            <button type="button" className="name-link" onClick={() => setKnown({ ...known, on: false })}>show</button>
          </p>
        )}
        {message && (
          <div className="note full message" role="status">
            <span>{message.text}</span>
            {message.files?.slice(0, 6).map((file) => (
              <button key={file} title={file} onClick={() => openFile(file)}>Open {file.split("/").pop()}</button>
            ))}
            <button aria-label="Dismiss message" title="Dismiss" onClick={() => setMessage(undefined)}>×</button>
          </div>
        )}
      </div>
      <div className="body">
        <div className="grid" ref={grid}>
          <DataTable layout={layout} columns={columns} rows={data?.rows ?? []}
            row={(row, r) => ({
              className: [marked.has(r) && "selected", rowClass?.(rowOf(row))].filter(Boolean).join(" ") || undefined,
              tabIndex: 0,
              onClick: (e) => select(r, e),
              // Ctrl and Shift clicks would otherwise select text across the rows.
              onMouseDown: (e) => {
                if (e.button !== 0 || !(e.shiftKey || e.ctrlKey || e.metaKey)) return;
                e.preventDefault();
                e.currentTarget.focus();
              },
              onKeyDown: (e) => {
                if (e.key === "Enter") return select(r, e);
                if (e.key !== "ContextMenu" && !(e.shiftKey && e.key === "F10")) return;
                e.preventDefault();
                // The keyboard points at no cell: the first one on screen with a value stands for the row.
                const ids = columns.map((c) => c.id);
                const order = arrange(ids, layout.order).filter((id) => ids.includes(id) && !layout.hidden.includes(id));
                if (!data || order.length === 0) return;
                const at = Math.max(0, order.findIndex((c) => row[data.columns.indexOf(c)]));
                const box = e.currentTarget.cells[at].getBoundingClientRect();
                openMenu(box.left, box.bottom, order[at], row);
              },
              onDoubleClick: (e) => {
                if (e.shiftKey || e.ctrlKey || e.metaKey) return;
                const script = source === SCRIPTS && data && scriptOf(Object.fromEntries(data.columns.map((c, i) => [c, row[i]])));
                if (script) return view(script);
                const file = fileOfRow(row);
                if (file) openFile(file);
              },
            })} />
          {data && total === 0 && !busy && <p className="note">No rows match.</p>}
        </div>
        {minimap && rowClass && data && (
          <Minimap asked={JSON.stringify([source, full(filter), version])} load={() => api.timelineOverview(full(filter), SLICES, combined)}
            colour={rowClass} grid={grid} offset={offset} total={total} title={minimap} onJump={jump} />
        )}
        {choosing && (
          <div className="facets">
            <label className="check">
              <input type="checkbox" checked={hideEmpty} onChange={(e) => keepEmpty(e.target.checked)} />
              Hide empty columns
            </label>
            <button onClick={layout.reset} title="Order, widths and hidden columns as at first">Reset columns</button>
            {listedColumns.map(([c, i]) => (
              <label className="check" key={c}>
                <input type="checkbox" checked={!layout.hidden.includes(c)} onChange={(e) => layout.toggle(c, e.target.checked)} />
                {c}{empty.some(([, at]) => at === i) ? " (empty)" : ""}
              </label>
            ))}
          </div>
        )}
        {online && <Online key={online.file ?? ""} file={online.file} onClose={() => setOnline(undefined)} />}
        {look !== undefined && <ReputationPanel key={look} id={look} onClose={() => setLook(undefined)} />}
        {listed !== undefined && (
          <div className="facets">
            <div className="row">
              <strong>Known-good list</strong>
              <button onClick={() => setListed(undefined)}>Close</button>
            </div>
            <p className="note">
              Always included, on the system drive: WinSxS, servicing, DriverStore, SystemApps, SystemResources,
              ImmersiveControlPanel and Microsoft's Store apps. A file there can still be bad.
            </p>
            <p className="note">
              Never hidden: tagged rows, shortcuts and jump lists, rows with arguments, and files the hidden scan listed.
            </p>
            <p className="note">Add your own, one per line: a folder, a full path, or name:file.exe</p>
            <textarea aria-label="Your known-good paths" value={listed} onChange={(e) => setListed(e.target.value)} />
            <button onClick={() => {
              setKnown({ on: true, rules: listed.split("\n").map((l) => l.trim()).filter(Boolean) });
              setListed(undefined);
            }}>Save and hide</button>
          </div>
        )}
        {facets && (
          <div className="facets">
            <div className="row">
              <strong>{facets.column}</strong>
              <button onClick={() => setFacets(undefined)}>Close</button>
            </div>
            <input type="search" autoFocus placeholder="Search values" aria-label={`Search values of ${facets.column}`}
              value={facets.find} onChange={(e) => setFacets({ ...facets, find: e.target.value })} />
            <label className="check">
              <input type="checkbox" checked={facets.rarest} onChange={(e) => setFacets({ ...facets, rarest: e.target.checked })} />
              Rarest first
            </label>
            <div className="row">
              <button disabled={!facets.ticked.length} onClick={() => applyTicked(false)}>Show only ticked</button>
              <button disabled={!facets.ticked.length} onClick={() => applyTicked(true)}>Exclude ticked</button>
            </div>
            {values && values.length >= VALUES && (
              <p className="note">Only the {VALUES} {facets.rarest ? "rarest" : "most frequent"} values are listed; search to find others.</p>
            )}
            {values?.length === 0 && <p className="note">No values match.</p>}
            {values?.map(([value, count]) => {
              const text = time.show(value, facets.column);
              return (
                <div className="row" key={value}>
                  <input type="checkbox" aria-label={`Tick ${text || "(empty)"}`} checked={facets.ticked.includes(value)}
                    onChange={(e) => tick(value, e.target.checked)} />
                  <button className="value" title={`Show only ${text}`} onClick={() => where(facets.column, "is", value)}>
                    {text || "(empty)"}
                  </button>
                  <span>{count.toLocaleString()}</span>
                  <button title="Exclude" aria-label={`Exclude ${text}`} onClick={() => where(facets.column, "is not", value)}>−</button>
                </div>
              );
            })}
          </div>
        )}
        {!onSelect && marks.last !== undefined && data?.rows[marks.last] && (
          <Detail entries={data.columns.map((c, i) => [c, data.rows[marks.last!][i]])} onClose={clearMarks} />
        )}
      </div>
      <div className="pager">
        <button disabled={offset === 0} onClick={() => setOffset(0)}>First</button>
        <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - size))}>Previous</button>
        <span>{total === 0 ? "0 rows" : `${offset + 1}–${Math.min(offset + size, total)} of ${total.toLocaleString()}`}</span>
        <button disabled={offset + size >= total} onClick={() => setOffset(offset + size)}>Next</button>
        <button disabled={offset + size >= total} onClick={() => setOffset(last)}>Last</button>
        <label className="check">
          Rows per page
          <select value={size} onChange={(e) => { setSize(Number(e.target.value)); setOffset(0); keep("pageSize", Number(e.target.value)); }}>
            {SIZES.map((n) => <option key={n}>{n}</option>)}
          </select>
        </label>
        {busy && <span role="status">Loading…</span>}
      </div>
      {menu && (
        <>
          <Layer onClose={() => setMenu(undefined)} />
          <Menu key={`${menu.x},${menu.y}`} x={menu.x} y={menu.y} label={menu.column} items={cellMenu(menu)}
            onClose={() => setMenu(undefined)} />
        </>
      )}
    </div>
  );
}
