// The side panels of the table (columns, known-good list, values of a column) and its pager.
import { useEffect, useState, type Dispatch, type SetStateAction } from "react";
import { api, type Filter, type Rule } from "../api";
import type { useTime } from "../time";
import { setKnown, type Known } from "../known";
import type { Layout } from "../DataTable";
import { condition } from "./cellMenu";

const SIZES = [100, 200, 500, 1000, 5000];
/** The most values the database counts for one column (query.rs `facets`). */
const VALUES = 200;

/** The Values panel. */
export type Facets = { column: string; find: string; rarest: boolean; ticked: string[] };

/** The values and counts of the column the panel is about. */
export function useFacetValues(
  source: string, facets: Facets | undefined, filter: Filter, full: (f: Filter) => Filter,
  extra: Rule[] | undefined, known: Known, version: number, fed: number, onError: (s: string) => void,
) {
  const [values, setValues] = useState<[string, number][]>();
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
  return [values, setValues] as const;
}

type ValuesProps = {
  facets: Facets;
  setFacets: Dispatch<SetStateAction<Facets | undefined>>;
  values?: [string, number][];
  time: ReturnType<typeof useTime>;
  /** Adds conditions to the filter. */
  add: (...rules: Rule[]) => void;
  where: (column: string, op: string, value: string) => void;
};

export function ValuesPanel({ facets, setFacets, values, time, add, where }: ValuesProps) {
  const tick = (value: string, on: boolean) =>
    setFacets((f) => f && { ...f, ticked: on ? [...f.ticked, value] : f.ticked.filter((v) => v !== value) });
  const applyTicked = (exclude: boolean) => {
    const { column, ticked } = facets;
    // "is one of" splits at | and trims, so such values, and the empty one, get a condition each.
    if (ticked.every((v) => v !== "" && v === v.trim() && !v.includes("|")))
      add({ column, op: exclude ? "is not one of" : "is one of", value: ticked.join("|") });
    else if (exclude) add(...ticked.map((v) => condition(column, "is not", v)));
    else add({ any: true, items: ticked.map((v) => condition(column, "is", v)) });
  };

  return (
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
  );
}

type ColumnsProps = {
  layout: Layout;
  /** Name and position of each column, in the order the table shows them. */
  listed: (readonly [string, number])[];
  /** Those left out for being empty. */
  empty: (readonly [string, number])[];
  hideEmpty: boolean;
  keepEmpty: (on: boolean) => void;
};

export function ColumnsPanel({ layout, listed, empty, hideEmpty, keepEmpty }: ColumnsProps) {
  return (
    <div className="facets">
      <label className="check">
        <input type="checkbox" checked={hideEmpty} onChange={(e) => keepEmpty(e.target.checked)} />
        Hide empty columns
      </label>
      <button onClick={layout.reset} title="Order, widths and hidden columns as at first">Reset columns</button>
      {listed.map(([c, i]) => (
        <label className="check" key={c}>
          <input type="checkbox" checked={!layout.hidden.includes(c)} onChange={(e) => layout.toggle(c, e.target.checked)} />
          {c}{empty.some(([, at]) => at === i) ? " (empty)" : ""}
        </label>
      ))}
    </div>
  );
}

export function KnownPanel({ listed, setListed }: { listed: string; setListed: (listed: string | undefined) => void }) {
  return (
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
  );
}

type PagerProps = {
  offset: number;
  size: number;
  total: number;
  busy: boolean;
  setOffset: (offset: number) => void;
  setSize: (size: number) => void;
};

export function Pager({ offset, size, total, busy, setOffset, setSize }: PagerProps) {
  const last = Math.max(0, Math.floor((total - 1) / size) * size);
  return (
    <div className="pager">
      <button disabled={offset === 0} onClick={() => setOffset(0)}>First</button>
      <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - size))}>Previous</button>
      <span>{total === 0 ? "0 rows" : `${offset + 1}–${Math.min(offset + size, total)} of ${total.toLocaleString()}`}</span>
      <button disabled={offset + size >= total} onClick={() => setOffset(offset + size)}>Next</button>
      <button disabled={offset + size >= total} onClick={() => setOffset(last)}>Last</button>
      <label className="check">
        Rows per page
        <select value={size} onChange={(e) => setSize(Number(e.target.value))}>
          {SIZES.map((n) => <option key={n}>{n}</option>)}
        </select>
      </label>
      {busy && <span role="status">Loading…</span>}
    </div>
  );
}
