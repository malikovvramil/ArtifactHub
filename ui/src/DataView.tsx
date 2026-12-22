import { useEffect, useState } from "react";
import { api, type Filter, type Page } from "./api";
import { EMPTY, FilterBar } from "./FilterBar";

export const PAGE = 200;

type Props = {
  source: string;
  initial?: Partial<Filter>;
  hide?: string[];
  onError: (s: string) => void;
  onSelect?: (row: Record<string, string>, set: (f: Filter) => void, reload: () => void) => void;
  toolbar?: React.ReactNode;
};
type Menu = { x: number; y: number; column: string; value: string };

/** A filterable, sortable, paged view of one table; the database does the work. */
export function DataView({ source, initial, hide = [], onError, onSelect, toolbar }: Props) {
  const [filter, setFilter] = useState<Filter>({ ...EMPTY, ...initial });
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<Page | null>(null);
  const [version, setVersion] = useState(0);
  const [busy, setBusy] = useState(true);
  const [selected, setSelected] = useState<number>();
  const [menu, setMenu] = useState<Menu>();
  const [facets, setFacets] = useState<{ column: string; values: [string, number][] }>();

  const change = (f: Filter) => {
    setFilter(f);
    setOffset(0);
    setFacets(undefined);
  };

  useEffect(() => {
    let current = true;
    setBusy(true);
    const timer = setTimeout(() => {
      api.page(source, filter, offset, PAGE).then(
        (p) => {
          if (!current) return;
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
    }, 200);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [source, filter, offset, version]);

  const where = (column: string, op: string, value: string) =>
    change({
      ...filter,
      rule: {
        any: false,
        items: [...(filter.rule.any && filter.rule.items.length ? [filter.rule] : filter.rule.items),
          { column, op: value === "" ? (op === "is" ? "is empty" : "is not empty") : op, value }],
      },
    });

  const showValues = (column: string) =>
    api.facets(source, column, filter).then((values) => setFacets({ column, values }), (e) => onError(String(e)));

  const select = (r: number) => {
    if (!data || !onSelect) return;
    setSelected(r);
    const row = Object.fromEntries(data.columns.map((c, i) => [c, data.rows[r][i] ?? ""]));
    onSelect(row, change, () => setVersion((v) => v + 1));
  };

  const sort = (column: string) =>
    change({ ...filter, sort: column, descending: filter.sort === column ? !filter.descending : column === "ts_utc" });

  const shown = (data?.columns ?? []).map((c, i) => [c, i] as const).filter(([c]) => !hide.includes(c));
  const total = data?.total ?? 0;

  return (
    <div className="main" onClick={() => setMenu(undefined)}>
      <div className="toolbar">
        <FilterBar source={source} columns={data?.columns ?? []} filter={filter} onChange={change} />
        {toolbar}
      </div>
      <div className="body">
        <div className="grid">
          <table>
            <thead>
              <tr>
                {shown.map(([c]) => (
                  <th key={c}>
                    <button className="head" onClick={() => sort(c)} title="Sort">
                      {c}{filter.sort === c ? (filter.descending ? " ↓" : " ↑") : ""}
                    </button>
                    <button className="head" aria-label={`Values of ${c}`} title="Values and counts" onClick={() => showValues(c)}>▾</button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data?.rows.map((row, r) => (
                <tr key={r} className={selected === r ? "selected" : undefined} tabIndex={onSelect ? 0 : undefined}
                  onClick={() => select(r)} onKeyDown={(e) => e.key === "Enter" && select(r)}>
                  {shown.map(([c, i]) => (
                    <td key={c} title={row[i] ?? ""}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        setMenu({ x: e.clientX, y: e.clientY, column: c, value: row[i] ?? "" });
                      }}>
                      {row[i]}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {facets && (
          <div className="facets">
            <div className="row">
              <strong>{facets.column}</strong>
              <button onClick={() => setFacets(undefined)}>Close</button>
            </div>
            {facets.values.map(([value, count]) => (
              <div className="row" key={value}>
                <button className="value" title={`Show only ${value}`} onClick={() => where(facets.column, "is", value)}>
                  {value || "(empty)"}
                </button>
                <span>{count.toLocaleString()}</span>
                <button title="Exclude" aria-label={`Exclude ${value}`} onClick={() => where(facets.column, "is not", value)}>−</button>
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="pager">
        <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
        <span>{total === 0 ? "0 rows" : `${offset + 1}–${Math.min(offset + PAGE, total)} of ${total.toLocaleString()}`}</span>
        <button disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>Next</button>
        {busy && <span role="status">Loading…</span>}
      </div>
      {menu && (
        <div className="menu" style={{ left: Math.min(menu.x, window.innerWidth - 220), top: Math.min(menu.y, window.innerHeight - 190) }}>
          <button onClick={() => where(menu.column, "is", menu.value)}>Show only this value</button>
          <button onClick={() => where(menu.column, "is not", menu.value)}>Exclude this value</button>
          <button disabled={!menu.value} onClick={() => where(menu.column, "contains", menu.value)}>Contains this</button>
          <button onClick={() => showValues(menu.column)}>All values in this column</button>
          <button disabled={!menu.value} onClick={() => navigator.clipboard.writeText(menu.value)}>Copy</button>
        </div>
      )}
    </div>
  );
}
