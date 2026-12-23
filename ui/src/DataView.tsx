import { useContext, useEffect, useRef, useState } from "react";
import { api, type DumpKind, type Filter, type Page, type Rule } from "./api";
import { DecodeValue, OpenFile, SearchEverywhere, Trace } from "./context";
import { markUtc, useTime } from "./time";
import { filePath, traceAs } from "./trace";
import { Detail } from "./Detail";
import { EMPTY, FilterBar } from "./FilterBar";
import { addKnown, knownRules, setKnown, useKnown } from "./known";
import { useVt } from "./vt";
import { Online } from "./Online";

const SIZES = [100, 200, 500, 1000, 5000];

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
  onSelect?: (row: Record<string, string>, set: (f: Filter) => void, reload: () => void) => void;
  toolbar?: React.ReactNode;
};
type Menu = { x: number; y: number; column: string; value: string; file: string | null; row: Record<string, string> };

/** A filterable, sortable, paged view of one table; the database does the work. */
export function DataView({ source, initial, hide = [], extra, onError, onSelect, toolbar }: Props) {
  const fresh = initial && !used.has(initial);
  const [filter, setFilter] = useState<Filter>(() => (fresh ? { ...EMPTY, ...initial } : views.get(source)?.filter ?? { ...EMPTY, ...initial }));
  const [offset, setOffset] = useState(() => (fresh ? 0 : views.get(source)?.offset ?? 0));
  const [size, setSize] = useState(() => stored("pageSize", 200));
  const [data, setData] = useState<Page | null>(null);
  const [version, setVersion] = useState(0);
  const [busy, setBusy] = useState(true);
  const [selected, setSelected] = useState<number>();
  const [menu, setMenu] = useState<Menu>();
  const [facets, setFacets] = useState<{ column: string; values: [string, number][] }>();
  const [hidden, setHidden] = useState<string[]>(() => stored(`columns:${source}`, []));
  const [hideEmpty, setHideEmpty] = useState(() => stored("hideEmpty", true));
  const [choosing, setChoosing] = useState(false);
  const [saved, setSaved] = useState("");
  const [exporting, setExporting] = useState(false);
  const valuesAsked = useRef(0);
  const [dumped, setDumped] = useState<string[]>([]);
  const root = useRef<HTMLDivElement>(null);
  const search = useContext(SearchEverywhere);
  const trace = useContext(Trace);
  const openFile = useContext(OpenFile);
  const decode = useContext(DecodeValue);
  const time = useTime();
  const known = useKnown();
  // These are always shown whole (see known.rs), so nothing offers to hide in them.
  const judged = !/^(hidden_content$|file_hashes$|online_hashes$|virustotal$|mhr_hashes$|bazaar_hashes$|lecmd|jlecmd)/.test(source);
  const [online, setOnline] = useState<{ file?: string }>();
  const answered = useVt().done;
  // New answers change what this table holds.
  const fed = source === "virustotal" ? answered : 0;
  const [listed, setListed] = useState<string>();
  const [applied, setApplied] = useState({ extra, known });
  // Other rows are hidden now, so the page, counts and export note no longer hold.
  if (applied.extra !== extra || applied.known !== known) {
    setApplied({ extra, known });
    setListed(undefined);
    setOffset(0);
    setFacets(undefined);
    setSaved("");
  }
  const full = (f: Filter): Filter => ({
    ...(extra ? { ...f, rule: { any: false, items: [f.rule, ...extra] } } : f),
    hide_known: known.on,
    known: known.rules,
  });

  useEffect(() => {
    if (initial) used.add(initial);
  }, []);
  useEffect(() => void views.set(source, { filter, offset }), [source, filter, offset]);

  const change = (f: Filter) => {
    valuesAsked.current++;
    setFilter(f);
    setOffset(0);
    setFacets(undefined);
    setSaved("");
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
          setBusy(false);
          setSelected(undefined);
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
  }, [source, filter, extra, known, offset, size, version, fed]);

  // Esc closes what is open; Ctrl+F goes to the search box of the view on screen.
  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      if (!root.current || getComputedStyle(root.current).visibility !== "visible") return;
      if (e.key === "Escape") {
        valuesAsked.current++;
        setMenu(undefined);
        setFacets(undefined);
        setChoosing(false);
        setListed(undefined);
        setSelected(undefined);
        setOnline(undefined);
      } else if (e.ctrlKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        root.current.querySelector<HTMLInputElement>(".search")?.focus();
      }
    };
    window.addEventListener("keydown", press);
    return () => window.removeEventListener("keydown", press);
  }, []);

  const where = (column: string, op: string, value: string) =>
    change({
      ...filter,
      rule: {
        any: false,
        items: [...(filter.rule.any && filter.rule.items.length ? [filter.rule] : filter.rule.items),
          { column, op: value === "" ? (op === "is" ? "is empty" : "is not empty") : op, value }],
      },
    });

  // One side panel at a time: together they would leave no room for the rows.
  const closePanels = () => {
    valuesAsked.current++;
    setChoosing(false);
    setListed(undefined);
    setFacets(undefined);
    setOnline(undefined);
  };
  const showValues = (column: string) => {
    closePanels();
    const id = valuesAsked.current;
    api.facets(source, column, full(filter)).then(
      (values) => id === valuesAsked.current && setFacets({ column, values }),
      (e) => onError(String(e)),
    );
  };

  const select = (r: number) => {
    if (!data) return;
    setSelected(r);
    const row = Object.fromEntries(data.columns.map((c, i) => [c, data.rows[r][i] ?? ""]));
    onSelect?.(row, change, () => setVersion((v) => v + 1));
  };

  // In the Files table every row is a file, whichever cell was clicked.
  const fileOfRow = (row: (string | null)[]) => (source === "files" && row[data?.columns.indexOf("path") ?? -1]) || null;

  const sort = (column: string) =>
    change({ ...filter, sort: column, descending: filter.sort === column ? !filter.descending : column === "ts_utc" });

  const dump = (kind: DumpKind, value: string) => {
    setDumped([]);
    setSaved("Dumping from the memory image…");
    api.memoryDump(kind, value).then(
      (files) => {
        setDumped(files);
        setSaved(`${files.length} file${files.length === 1 ? "" : "s"} dumped and added to Samples.`);
      },
      (e) => {
        setSaved("");
        onError(String(e));
      },
    );
  };

  const keepSample = (path: string) => {
    setDumped([]);
    api.sampleAdd(path).then(
      () => setSaved(`Added to Samples: ${path}`),
      (e) => onError(String(e)),
    );
  };

  /** What can be taken out of memory for the row under the pointer. */
  const dumps = (row: Record<string, string>): [string, DumpKind, string][] => {
    if (!source.startsWith("mem_")) return [];
    if (source === "mem_filescan") return /^0x[0-9a-f]+$/i.test(row.Offset ?? "") ? [["Dump this file from memory", "file", row.Offset]] : [];
    const pid = row.PID ?? "";
    if (!/^\d+$/.test(pid) || pid === "0") return [];
    return [
      [`Dump program of PID ${pid}`, "program", pid],
      [`Dump injected code of PID ${pid}`, "injected", pid],
      [`Dump DLLs of PID ${pid}`, "dlls", pid],
      [`Dump all memory of PID ${pid}`, "memory", pid],
    ];
  };

  const exportAll = () => {
    setSaved("Exporting…");
    setExporting(true);
    api.export(source, full(filter)).then(
      ([path, rows]) => {
        const left = known.on && data?.hidden ? `; ${data.hidden.toLocaleString()} known-good rows left out` : "";
        setSaved(`${rows.toLocaleString()} rows saved to ${path}${left}`);
      },
      (e) => {
        setSaved("");
        onError(String(e));
      },
    ).finally(() => setExporting(false));
  };

  const all = (data?.columns ?? []).map((c, i) => [c, i] as const).filter(([c]) => !hide.includes(c));
  // The timeline keeps its few columns, so user and tag never come and go.
  const empty = hideEmpty && source !== "events" && data && data.rows.length > 0 ? all.filter(([, i]) => data.rows.every((r) => !r[i])) : [];
  const shown = all.filter(([c, i]) => !hidden.includes(c) && !empty.some(([, at]) => at === i));
  const total = data?.total ?? 0;
  const last = Math.max(0, Math.floor((total - 1) / size) * size);

  return (
    <div className="main" ref={root} onClick={() => setMenu(undefined)}>
      <div className="toolbar">
        <FilterBar source={source} columns={data?.columns ?? []} filter={filter} onChange={change} />
        <div className="row">
          <button aria-expanded={choosing} onClick={() => { closePanels(); setChoosing(!choosing); }}>Columns</button>
          <button disabled={!total || exporting} onClick={exportAll}>Export CSV</button>
          {toolbar}
          {/^(files|file_hashes|online_hashes|virustotal|mhr_hashes|bazaar_hashes)$/.test(source) && (
            <button aria-expanded={!!online} onClick={() => { closePanels(); setOnline(online ? undefined : {}); }}>Online checks</button>
          )}
          {judged && <>
          <label className="check" title="Leaves out Windows' own component folders and the paths you listed. Nothing is deleted.">
            <input type="checkbox" checked={known.on} onChange={(e) => setKnown({ ...known, on: e.target.checked })} />
            Hide known-good
          </label>
          <button aria-expanded={listed !== undefined}
            onClick={() => { closePanels(); setListed(listed === undefined ? known.rules.join("\n") : undefined); }}>
            Known list
          </button>
          </>}
        </div>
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
            {data.hidden.toLocaleString()} matching rows are hidden as known-good. Nothing is deleted; untick to see them.
          </p>
        )}
        {saved && (
          <p className="note full" role="status">
            {saved}
            {dumped.slice(0, 6).map((file) => (
              <button key={file} title={file} onClick={() => openFile(file)}>Open {file.split("/").pop()}</button>
            ))}
          </p>
        )}
      </div>
      <div className="body">
        <div className="grid">
          <table>
            <thead>
              <tr>
                {shown.map(([c, i]) => (
                  <th key={c}>
                    <button className="head" onClick={() => sort(c)} title="Sort">
                      {c}{filter.sort === c ? (filter.descending ? " ↓" : " ↑") : ""}
                    </button>
                    <button className="head" aria-label={`Values of ${c}`} title="Values and counts" onClick={() => showValues(c)}>▾</button>
                    {data && time.tag(c, data.rows.map((r) => r[i])) && (
                      <span className="zone" title="Times in this column are shown in this zone">{time.zone}</span>
                    )}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data?.rows.map((row, r) => (
                <tr key={r} className={selected === r ? "selected" : undefined} tabIndex={0}
                  onClick={() => select(r)} onKeyDown={(e) => e.key === "Enter" && select(r)}
                  onDoubleClick={() => {
                    const file = fileOfRow(row);
                    if (file) openFile(file);
                  }}>
                  {shown.map(([c, i]) => (
                    <td key={c} title={tip(time.show(row[i], c))}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        const value = row[i] ?? "";
                        const whole = Object.fromEntries(data.columns.map((name, at) => [name, row[at] ?? ""]));
                        setMenu({ x: e.clientX, y: e.clientY, column: c, value, file: fileOfRow(row) ?? filePath(c, value), row: whole });
                      }}>
                      {time.show(row[i], c)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          {data && total === 0 && !busy && <p className="note">No rows match.</p>}
        </div>
        {choosing && (
          <div className="facets">
            <label className="check">
              <input type="checkbox" checked={hideEmpty} onChange={(e) => { setHideEmpty(e.target.checked); keep("hideEmpty", e.target.checked); }} />
              Hide empty columns
            </label>
            {all.map(([c, i]) => (
              <label className="check" key={c}>
                <input type="checkbox" checked={!hidden.includes(c)}
                  onChange={(e) => {
                    const next = e.target.checked ? hidden.filter((h) => h !== c) : [...hidden, c];
                    setHidden(next);
                    keep(`columns:${source}`, next);
                  }} />
                {c}{empty.some(([, at]) => at === i) ? " (empty)" : ""}
              </label>
            ))}
          </div>
        )}
        {online && <Online key={online.file ?? ""} file={online.file} onClose={() => setOnline(undefined)} />}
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
            {facets.values.map(([value, count]) => (
              <div className="row" key={value}>
                <button className="value" title={`Show only ${time.show(value, facets.column)}`} onClick={() => where(facets.column, "is", value)}>
                  {time.show(value, facets.column) || "(empty)"}
                </button>
                <span>{count.toLocaleString()}</span>
                <button title="Exclude" aria-label={`Exclude ${time.show(value, facets.column)}`} onClick={() => where(facets.column, "is not", value)}>−</button>
              </div>
            ))}
          </div>
        )}
        {!onSelect && selected !== undefined && data?.rows[selected] && (
          <Detail entries={data.columns.map((c, i) => [c, data.rows[selected][i]])} onClose={() => setSelected(undefined)} />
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
        <div className="menu" style={{ left: Math.min(menu.x, window.innerWidth - 250),
          top: Math.max(0, Math.min(menu.y, window.innerHeight - 410 - 28 * (dumps(menu.row).length + 1))) }}>
          {dumps(menu.row).map(([label, kind, value]) => (
            <button key={label} onClick={() => dump(kind, value)}>{label}</button>
          ))}
          <button disabled={!menu.file} onClick={() => menu.file && openFile(menu.file)}>Open file</button>
          <button disabled={!menu.file} title="Sends the file's hash only" onClick={() => { if (menu.file) { closePanels(); setOnline({ file: menu.file }); } }}>
            Check online
          </button>
          <button disabled={!menu.file} onClick={() => menu.file && keepSample(menu.file)}>Add file to Samples</button>
          <button onClick={() => where(menu.column, "is", menu.value)}>Show only this value</button>
          <button onClick={() => where(menu.column, "is not", menu.value)}>Exclude this value</button>
          <button disabled={!menu.value} onClick={() => where(menu.column, "contains", menu.value)}>Contains this</button>
          <button onClick={() => showValues(menu.column)}>All values in this column</button>
          <button disabled={!menu.value} onClick={() => search(menu.value)}>Find everywhere</button>
          <button disabled={!traceAs(menu.column, menu.value)} onClick={() => {
            const as = traceAs(menu.column, menu.value);
            if (as) trace(as.kind, as.value);
          }}>Trace across all tools</button>
          <button disabled={!menu.value} onClick={() => decode(markUtc(menu.value, menu.column))}>Decode</button>
          {judged && knownRules(menu.column, menu.value).map(([label, rule]) => (
            <button key={label} onClick={() => addKnown(rule)}>{label}</button>
          ))}
          <button disabled={!menu.value} onClick={() => navigator.clipboard.writeText(time.show(menu.value, menu.column))}>Copy</button>
          {time.show(menu.value, menu.column) !== menu.value && (
            <button onClick={() => navigator.clipboard.writeText(menu.value)}>Copy original UTC value</button>
          )}
        </div>
      )}
    </div>
  );
}
