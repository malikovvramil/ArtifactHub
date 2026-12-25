import { useContext, useEffect, useRef, useState } from "react";
import { ALL_EVENTS, api, type Filter, type Page, type Rule } from "./api";
import { OpenFile, ViewText } from "./context";
import { isTime, useTime } from "./time";
import { filePath } from "./trace";
import { Detail } from "./Detail";
import { EMPTY } from "./FilterBar";
import { useKnown } from "./known";
import { useVt } from "./vt";
import { useTiVersion } from "./ti";
import { ReputationPanel } from "./Reputation";
import { Online } from "./Online";
import { scriptOf, SCRIPTS } from "./ScriptView";
import { Minimap, SLICES } from "./Minimap";
import { arrange, DataTable, Layer, useLayout, type Column } from "./DataTable";
import { Menu, type MenuEntry } from "./Menu";
import { HASH_TABLES, useChecked } from "./Passwords";
import { condition, cut, useCellMenu, type Clicked } from "./tableview/cellMenu";
import { ColumnsPanel, KnownPanel, Pager, useFacetValues, ValuesPanel, type Facets } from "./tableview/Panels";
import { Toolbar } from "./tableview/Toolbar";
import { useFileActions } from "./tableview/useFileActions";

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
  const layout = useLayout(source);
  const [hideEmpty, setHideEmpty] = useState(() => stored("hideEmpty", true));
  const [choosing, setChoosing] = useState(false);
  const { message, setMessage, exporting, dump, keepSample, exportAll } = useFileActions(onError);
  const root = useRef<HTMLDivElement>(null);
  const grid = useRef<HTMLDivElement>(null);
  // A row asked for on a page that is still to be loaded.
  const wanted = useRef<number>(undefined);
  const openFile = useContext(OpenFile);
  const view = useContext(ViewText);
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
  const [values, setValues] = useFacetValues(source, facets, filter, full, extra, known, version, fed, onError);
  const showValues = (column: string) => {
    closePanels();
    setValues(undefined);
    setFacets({ column, find: "", rarest: false, ticked: [] });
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

  const openMenu = (x: number, y: number, column: string, row: (string | null)[]) => {
    if (!data) return;
    const value = cut(source, column) ? "" : row[data.columns.indexOf(column)] ?? "";
    setMenu({ x, y, column, value, file: fileOfRow(row) ?? filePath(column, value), row: rowOf(row) });
  };

  const cellMenu = useCellMenu({
    source, columns: data?.columns, combined, judged, time, change, where, showValues, closePanels, clearMarks, setLook, setOnline, keepSample, dump, onError,
  });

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
        {!cut(source, c) && (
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
  const keepEmpty = (on: boolean) => {
    setHideEmpty(on);
    keep("hideEmpty", on);
  };

  return (
    <div className="main" ref={root}>
      <Toolbar source={source} data={data} filter={filter} change={change} combined={combined} judged={judged} hashes={hashes}
        time={time} known={known} closePanels={closePanels} choosing={choosing} setChoosing={setChoosing} hideEmpty={hideEmpty}
        keepEmpty={keepEmpty} listed={listed} setListed={setListed} online={online} setOnline={setOnline} total={total}
        exporting={exporting} exportAll={() => exportAll(source, full(filter), known.on ? data?.hidden : 0)}
        message={message} dismiss={() => setMessage(undefined)} openFile={openFile} toolbar={toolbar} viewItems={viewItems}
        exportItems={exportItems} onViewClick={onViewClick} notice={notice} />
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
        {choosing && <ColumnsPanel layout={layout} listed={listedColumns} empty={empty} hideEmpty={hideEmpty} keepEmpty={keepEmpty} />}
        {online && <Online key={online.file ?? ""} file={online.file} onClose={() => setOnline(undefined)} />}
        {look !== undefined && <ReputationPanel key={look} id={look} onClose={() => setLook(undefined)} />}
        {listed !== undefined && <KnownPanel listed={listed} setListed={setListed} />}
        {facets && <ValuesPanel facets={facets} setFacets={setFacets} values={values} time={time} add={add} where={where} />}
        {!onSelect && marks.last !== undefined && data?.rows[marks.last] && (
          <Detail entries={data.columns.map((c, i) => [c, data.rows[marks.last!][i]])} onClose={clearMarks} />
        )}
      </div>
      <Pager offset={offset} size={size} total={total} busy={busy} setOffset={setOffset}
        setSize={(n) => { setSize(n); setOffset(0); keep("pageSize", n); }} />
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
