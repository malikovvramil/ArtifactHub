import { useContext, useEffect, useRef, useState } from "react";
import { api, listen, type Filter, type Indicator, type IocFilter, type IocPage } from "./api";
import { Busy } from "./Busy";
import { SearchEverywhere } from "./context";
import { DataTable, type Column } from "./DataTable";
import { MenuButton } from "./Menu";
import { useKnown } from "./known";
import { label } from "./labels";
import { useTime } from "./time";

type Props = {
  active: boolean;
  onOpen: (source: string, filter: Partial<Filter>) => void;
  onError: (s: string) => void;
};

const KINDS: [string, string][] = [
  ["", "All kinds"], ["url", "URLs"], ["domain", "Domains"], ["ip", "IP addresses"],
  ["md5", "MD5"], ["sha1", "SHA-1"], ["sha256", "SHA-256"], ["0x address", "0x addresses"],
];
const SIZE = 200;
/** Table buttons beside a value; with more, the last of them holds the rest. */
const PLACES = 3;

export function Indicators({ active, onOpen, onError }: Props) {
  const [kind, setKind] = useState("");
  const [text, setText] = useState("");
  const [everything, setEverything] = useState(false);
  const [sort, setSort] = useState({ sort: "", descending: false });
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<IocPage>();
  const [building, setBuilding] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [line, setLine] = useState("");
  const [saved, setSaved] = useState("");
  // A new number reads the list again, after it was built.
  const [built, setBuilt] = useState(0);
  const everywhere = useContext(SearchEverywhere);
  const known = useKnown();
  const time = useTime();

  const filter: IocFilter = { kind, text, everything, known: known.rules, ...sort };
  const latest = useRef(0);
  useEffect(() => {
    if (!active) return;
    const id = ++latest.current;
    const load = () => api.iocPage(filter, offset, SIZE).then(
      (page) => {
        if (id !== latest.current) return;
        // The list may have shrunk under this page; ask again for the last one there is.
        if (offset > 0 && offset >= page.total) setOffset(Math.max(0, Math.ceil(page.total / SIZE) - 1) * SIZE);
        else setData(page);
      },
      (e) => id === latest.current && onError(String(e)),
    );
    const wait = setTimeout(load, 200);
    return () => clearTimeout(wait);
  }, [active, kind, text, everything, sort, offset, known, built]);

  /** A change of what is listed starts from its first page. */
  const narrow = (change: () => void) => {
    change();
    setOffset(0);
    setSaved("");
  };

  const build = () => {
    setBuilding(true);
    setLine("");
    setSaved("");
    onError("");
    let stop: (() => void) | undefined;
    listen<string>("progress", (e) => setLine(e.payload))
      .then((off) => {
        stop = off;
        return api.iocBuild();
      })
      .then(() => { setOffset(0); setBuilt((n) => n + 1); }, (e) => onError(String(e)))
      .finally(() => {
        stop?.();
        setBuilding(false);
      });
  };

  const exportAll = () => {
    setExporting(true);
    setSaved("Exporting…");
    api.iocExport(filter).then(
      ([path, rows]) => setSaved(`${rows.toLocaleString()} rows saved to ${path}`),
      (e) => { setSaved(""); onError(String(e)); },
    ).finally(() => setExporting(false));
  };

  const head = (id: string, title: string) => (
    <button className="head" onClick={() => narrow(() => setSort({ sort: id, descending: sort.sort === id && !sort.descending }))}>
      {title}{sort.sort === id ? (sort.descending ? " ▼" : " ▲") : ""}
    </button>
  );
  const when = (value: string | null, column: string) => time.show(value, column);
  const zone = (column: string, pick: (row: Indicator) => string | null) => time.tag(column, data?.rows.map(pick) ?? []);

  const columns: Column<Indicator>[] = [
    { id: "kind", title: "Kind", head: head("kind", "Kind"), cell: (r) => r.kind },
    {
      id: "value",
      title: "Value",
      head: head("value", "Value"),
      cell: (r) => <button title="Find everywhere" onClick={() => everywhere(r.value)}>{r.value}</button>,
      td: (r) => ({ title: r.value }),
    },
    { id: "count", title: "Times", head: head("count", "Times"), cell: (r) => r.count.toLocaleString() },
    {
      id: "tables",
      title: "Found in",
      cell: (r) => {
        const shown = r.tables.length > PLACES ? PLACES - 1 : PLACES;
        const show = (table: string) => onOpen(table, { text: r.value });
        return (
          <>
            {r.tables.slice(0, shown).map(([table, count]) => (
              <button key={table} title={`Show these rows (${count.toLocaleString()} times)`} onClick={() => show(table)}>
                {label(table)}
              </button>
            ))}
            {r.tables.length > shown && (
              <MenuButton label={`+${r.tables.length - shown} ▾`} title="More tables"
                items={r.tables.slice(shown).map(([table, count]) => (
                  { label: label(table), note: count.toLocaleString(), run: () => show(table) }))} />
            )}
          </>
        );
      },
      td: (r) => ({ title: r.tables.map(([table, count]) => `${label(table)}: ${count}`).join("\n") }),
    },
    {
      id: "first_seen", title: "First seen", head: head("first_seen", `First seen ${zone("first_seen", (r) => r.first_seen)}`),
      cell: (r) => when(r.first_seen, "first_seen"),
    },
    {
      id: "last_seen", title: "Last seen", head: head("last_seen", `Last seen ${zone("last_seen", (r) => r.last_seen)}`),
      cell: (r) => when(r.last_seen, "last_seen"),
    },
    { id: "note", title: "Note", head: head("note", "Note"), cell: (r) => r.note },
  ];

  const total = data?.total ?? 0;
  return (
    <div className="main">
      <div className="toolbar">
        <button className={data?.built ? undefined : "primary"} disabled={building} onClick={build}>
          {data?.built ? "Build again" : "Build list"}
        </button>
        {data?.built && (
          <>
            <select aria-label="Kind" value={kind} onChange={(e) => narrow(() => setKind(e.target.value))}>
              {KINDS.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
            </select>
            <input aria-label="Filter values" placeholder="Value contains…" value={text}
              onChange={(e) => narrow(() => setText(e.target.value))} />
            <label className="check">
              <input type="checkbox" checked={everything} onChange={(e) => narrow(() => setEverything(e.target.checked))} />
              Show common and private
            </label>
            <button disabled={exporting || total === 0} onClick={exportAll}>Export CSV</button>
          </>
        )}
        {data?.stale && <p className="note full" role="status">The case changed after this list was made. Build again.</p>}
        {!!data?.dropped && (
          <p className="note full" role="status">
            Not every value is listed: there were too many different ones. {data.dropped.toLocaleString()} finds were left out.
          </p>
        )}
        {data && !everything && data.hidden > 0 && (
          <p className="note full" role="status">
            {data.hidden.toLocaleString()} common, private, known-good or file-inventory values are not shown.
          </p>
        )}
        {saved && <p className="note full" role="status">{saved}</p>}
      </div>
      <div className="grid">
        {data && !data.built && !building && (
          <p className="note">
            Lists the URLs, domains, IP addresses, file hashes and 0x addresses written anywhere in this case. Nothing is looked up online.
          </p>
        )}
        {data?.built && <DataTable name="indicators" columns={columns} rows={data.rows} rowKey={(r) => `${r.kind} ${r.value}`} />}
        {data?.built && total === 0 && <p className="note">No rows match.</p>}
      </div>
      {building && <Busy label="Building the list…" line={line} onCancel={() => api.cancel().catch((e) => onError(String(e)))} />}
      {data?.built && (
        <div className="pager">
          <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - SIZE))}>Previous</button>
          <span>{total === 0 ? "0 rows" : `${offset + 1}–${Math.min(offset + SIZE, total)} of ${total.toLocaleString()}`}</span>
          <button disabled={offset + SIZE >= total} onClick={() => setOffset(offset + SIZE)}>Next</button>
        </div>
      )}
    </div>
  );
}
