import { useContext, useRef, useState } from "react";
import { api, type Filter } from "./api";
import { OpenFile } from "./context";
import { DataView } from "./DataView";
import { Fields } from "./Detail";
import { EMPTY } from "./FilterBar";
import { filePath } from "./trace";

const shift = (ts: string, minutes: number) =>
  new Date(Date.parse(ts.slice(0, 19).replace(" ", "T") + "Z") + minutes * 60000).toISOString().slice(0, 19).replace("T", " ");

type Picked = { row: Record<string, string>; set: (f: Filter) => void; reload: () => void };

export function Timeline({ initial, onError }: { initial?: Partial<Filter>; onError: (s: string) => void }) {
  const [picked, setPicked] = useState<Picked>();
  const [raw, setRaw] = useState<[string, string | null][]>([]);
  const [tag, setTag] = useState("");
  const [note, setNote] = useState("");
  const [saved, setSaved] = useState("");
  const openFile = useContext(OpenFile);
  const latest = useRef(0);

  const select = (row: Record<string, string>, set: Picked["set"], reload: Picked["reload"]) => {
    setPicked({ row, set, reload });
    setTag(row.tag);
    setNote(row.note);
    // The fields of the row picked before must not sit under this one, nor arrive late.
    const id = ++latest.current;
    setRaw([]);
    api.rawRow(Number(row.id)).then((r) => id === latest.current && setRaw(r), (e) => onError(String(e)));
  };

  const only = (column: string, op: string, value: string) =>
    picked?.set({ ...EMPTY, rule: { any: false, items: [{ column, op, value }] } });
  const around = (ts: string) => picked?.set({ ...EMPTY, from: shift(ts, -5), to: shift(ts, 5) });

  const [exporting, setExporting] = useState(false);
  const report = () => {
    setExporting(true);
    setSaved("Exporting…");
    api.report()
      .then((path) => setSaved(`Saved to ${path}`), (e) => { setSaved(""); onError(String(e)); })
      .finally(() => setExporting(false));
  };
  const file = picked?.row.path.split("\\").pop() ?? "";
  // The row's own path column is not shown in the table, so offer it here.
  const open = picked && filePath("path", picked.row.path);

  return (
    <section className="split">
      <DataView source="events" initial={initial} hide={["id", "path", "note"]} onError={onError} onSelect={select}
        toolbar={<><button disabled={exporting} onClick={report}>Export tagged</button>{saved && <span className="note">{saved}</span>}</>} />
      {picked && (
        <aside>
          <div className="row">
            <button disabled={!picked.row.ts_utc} onClick={() => around(picked.row.ts_utc)}>
              ±5 minutes
            </button>
            <button disabled={!file} onClick={() => only("", "contains", file)}>Same file</button>
            {open && <button onClick={() => openFile(open)}>Open file</button>}
            <button onClick={() => setPicked(undefined)}>Close</button>
          </div>
          <label>Tag<input value={tag} onChange={(e) => setTag(e.target.value)} /></label>
          <label>Note<textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} /></label>
          <button className="primary"
            onClick={() => api.setTag(Number(picked.row.id), tag, note).then(picked.reload, (e) => onError(String(e)))}>
            Save tag
          </button>
          <Fields entries={raw} />
        </aside>
      )}
    </section>
  );
}
