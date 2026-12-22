import { useEffect, useState } from "react";
import { api, type Filter } from "./api";
import { Grid, PAGE, Pager, usePage } from "./Grid";

const EMPTY: Filter = { text: "", artifact: "", from: "", to: "", tagged: false };

const shift = (ts: string, minutes: number) =>
  new Date(Date.parse(ts.slice(0, 19).replace(" ", "T") + "Z") + minutes * 60000).toISOString().slice(0, 19).replace("T", " ");

export function Timeline({ onError }: { onError: (s: string) => void }) {
  const [filter, setFilter] = useState<Filter>(EMPTY);
  const [artifacts, setArtifacts] = useState<string[]>([]);
  const [selected, setSelected] = useState<number>();
  const [raw, setRaw] = useState<[string, string | null][]>([]);
  const [tag, setTag] = useState("");
  const [note, setNote] = useState("");
  const [saved, setSaved] = useState("");
  const { data, offset, setOffset, reload } = usePage(
    (o) => api.timeline(filter, o, PAGE),
    [filter],
    onError,
  );

  useEffect(() => void api.artifacts().then(setArtifacts, (e) => onError(String(e))), []);
  useEffect(() => setSelected(undefined), [filter, offset]);

  const cell = (name: string) =>
    data && selected !== undefined ? data.rows[selected]?.[data.columns.indexOf(name)] ?? "" : "";

  const select = (row: number) => {
    setSelected(row);
    const get = (name: string) => data!.rows[row][data!.columns.indexOf(name)] ?? "";
    setTag(get("tag"));
    setNote(get("note"));
    api.rawRow(Number(get("id"))).then(setRaw, (e) => onError(String(e)));
  };

  const set = (patch: Partial<Filter>) => setFilter({ ...filter, ...patch });

  const report = () => api.report().then((path) => setSaved(`Saved to ${path}`), (e) => onError(String(e)));

  return (
    <section className="split">
      <div className="main">
        <div className="toolbar">
          <input placeholder="Search words" aria-label="Search" value={filter.text} onChange={(e) => set({ text: e.target.value })} />
          <select aria-label="Artifact" value={filter.artifact} onChange={(e) => set({ artifact: e.target.value })}>
            <option value="">All tools</option>
            {artifacts.map((a) => <option key={a}>{a}</option>)}
          </select>
          <input placeholder="From (UTC) 2020-04-01" aria-label="From" value={filter.from} onChange={(e) => set({ from: e.target.value })} />
          <input placeholder="To (UTC)" aria-label="To" value={filter.to} onChange={(e) => set({ to: e.target.value })} />
          <label className="check">
            <input type="checkbox" checked={filter.tagged} onChange={(e) => set({ tagged: e.target.checked })} /> Tagged
          </label>
          <button onClick={() => setFilter(EMPTY)}>Clear</button>
          <button onClick={report}>Export tagged</button>
        </div>
        {saved && <p className="note">{saved}</p>}
        {data && <Grid columns={data.columns} rows={data.rows} hide={["id", "path", "note"]} selected={selected} onSelect={select} />}
        {data && <Pager offset={offset} total={data.total} onChange={setOffset} />}
      </div>
      {selected !== undefined && (
        <aside>
          <div className="row">
            <button onClick={() => set({ ...EMPTY, from: shift(cell("ts_utc"), -5), to: shift(cell("ts_utc"), 5) })}>±5 minutes</button>
            <button onClick={() => set({ ...EMPTY, text: cell("path").split("\\").pop() ?? "" })} disabled={!cell("path")}>Same file</button>
            <button onClick={() => setSelected(undefined)}>Close</button>
          </div>
          <label>Tag<input value={tag} onChange={(e) => setTag(e.target.value)} /></label>
          <label>Note<textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} /></label>
          <button className="primary" onClick={() => api.setTag(Number(cell("id")), tag, note).then(reload, (e) => onError(String(e)))}>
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
