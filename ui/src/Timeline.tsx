import { useState } from "react";
import { api, type Filter } from "./api";
import { DataView } from "./DataView";
import { EMPTY } from "./FilterBar";

const shift = (ts: string, minutes: number) =>
  new Date(Date.parse(ts.slice(0, 19).replace(" ", "T") + "Z") + minutes * 60000).toISOString().slice(0, 19).replace("T", " ");

type Picked = { row: Record<string, string>; set: (f: Filter) => void; reload: () => void };

export function Timeline({ initial, onError }: { initial?: Partial<Filter>; onError: (s: string) => void }) {
  const [picked, setPicked] = useState<Picked>();
  const [raw, setRaw] = useState<[string, string | null][]>([]);
  const [tag, setTag] = useState("");
  const [note, setNote] = useState("");
  const [saved, setSaved] = useState("");

  const select = (row: Record<string, string>, set: Picked["set"], reload: Picked["reload"]) => {
    setPicked({ row, set, reload });
    setTag(row.tag);
    setNote(row.note);
    api.rawRow(Number(row.id)).then(setRaw, (e) => onError(String(e)));
  };

  const only = (column: string, op: string, value: string) =>
    picked?.set({ ...EMPTY, rule: { any: false, items: [{ column, op, value }] } });

  const report = () => api.report().then((path) => setSaved(`Saved to ${path}`), (e) => onError(String(e)));
  const file = picked?.row.path.split("\\").pop() ?? "";

  return (
    <section className="split">
      <DataView source="events" initial={initial} hide={["id", "path", "note"]} onError={onError} onSelect={select}
        toolbar={<div className="row"><button onClick={report}>Export tagged</button>{saved && <span className="note">{saved}</span>}</div>} />
      {picked && (
        <aside>
          <div className="row">
            <button onClick={() => only("ts_utc", "between", `${shift(picked.row.ts_utc, -5)} | ${shift(picked.row.ts_utc, 5)}`)}>
              ±5 minutes
            </button>
            <button disabled={!file} onClick={() => only("", "contains", file)}>Same file</button>
            <button onClick={() => setPicked(undefined)}>Close</button>
          </div>
          <label>Tag<input value={tag} onChange={(e) => setTag(e.target.value)} /></label>
          <label>Note<textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} /></label>
          <button className="primary"
            onClick={() => api.setTag(Number(picked.row.id), tag, note).then(picked.reload, (e) => onError(String(e)))}>
            Save tag
          </button>
          <dl>
            {raw.map(([k, v]) => v && (
              <div key={k}><dt>{k}</dt><dd>{v}</dd></div>
            ))}
          </dl>
        </aside>
      )}
    </section>
  );
}
