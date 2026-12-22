import { useEffect, useState } from "react";
import { api } from "./api";
import { Grid, PAGE, Pager, usePage } from "./Grid";

export function Tables({ fixed, onError }: { fixed?: string; onError: (s: string) => void }) {
  const [list, setList] = useState<[string, number][]>([]);
  const [name, setName] = useState(fixed ?? "");
  const [text, setText] = useState("");
  const { data, offset, setOffset } = usePage(
    (o) => (name ? api.table(name, text, o, PAGE) : Promise.resolve({ columns: [], rows: [], total: 0 })),
    [name, text],
    onError,
  );

  useEffect(() => {
    if (!fixed) api.tables().then(setList, (e) => onError(String(e)));
  }, []);

  return (
    <section className="split">
      {!fixed && (
        <nav className="list">
          {list.map(([t, n]) => (
            <button key={t} className={t === name ? "selected" : undefined} onClick={() => setName(t)}>
              <span>{t}</span><span>{n.toLocaleString()}</span>
            </button>
          ))}
        </nav>
      )}
      <div className="main">
        <div className="toolbar">
          <input placeholder="Search words" aria-label="Search" value={text} onChange={(e) => setText(e.target.value)} />
        </div>
        {name && data ? <Grid columns={data.columns} rows={data.rows} /> : <p className="note">Choose a table.</p>}
        {name && data && <Pager offset={offset} total={data.total} onChange={setOffset} />}
      </div>
    </section>
  );
}
