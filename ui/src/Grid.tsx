import { useEffect, useState } from "react";
import type { Page } from "./api";

export const PAGE = 200;

/** Loads one page at a time; the database does the filtering. */
export function usePage(load: (offset: number) => Promise<Page>, deps: unknown[], onError: (e: string) => void) {
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<Page | null>(null);
  const [version, setVersion] = useState(0);
  useEffect(() => setOffset(0), deps);
  useEffect(() => {
    let current = true;
    const timer = setTimeout(() => {
      load(offset).then((p) => current && setData(p), (e) => current && onError(String(e)));
    }, 200);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [...deps, offset, version]);
  return { data, offset, setOffset, reload: () => setVersion((v) => v + 1) };
}

export function Pager({ offset, total, onChange }: { offset: number; total: number; onChange: (o: number) => void }) {
  return (
    <div className="pager">
      <button disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - PAGE))}>Previous</button>
      <span>
        {total === 0 ? "0 rows" : `${offset + 1}–${Math.min(offset + PAGE, total)} of ${total.toLocaleString()}`}
      </span>
      <button disabled={offset + PAGE >= total} onClick={() => onChange(offset + PAGE)}>Next</button>
    </div>
  );
}

type Props = {
  columns: string[];
  rows: (string | null)[][];
  hide?: string[];
  selected?: number;
  onSelect?: (row: number) => void;
};

export function Grid({ columns, rows, hide = [], selected, onSelect }: Props) {
  const shown = columns.map((c, i) => [c, i] as const).filter(([c]) => !hide.includes(c));
  return (
    <div className="grid">
      <table>
        <thead>
          <tr>{shown.map(([c]) => <th key={c}>{c}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row, r) => (
            <tr
              key={r}
              className={selected === r ? "selected" : undefined}
              tabIndex={onSelect ? 0 : undefined}
              onClick={() => onSelect?.(r)}
              onKeyDown={(e) => e.key === "Enter" && onSelect?.(r)}
            >
              {shown.map(([c, i]) => <td key={c} title={row[i] ?? ""}>{row[i]}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
