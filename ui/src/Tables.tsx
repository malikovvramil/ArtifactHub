import { useEffect, useState } from "react";
import { api, type Filter } from "./api";
import { DataView } from "./DataView";
import { label } from "./labels";

type Props = { fixed?: string; open?: string; initial?: Partial<Filter>; onError: (s: string) => void };

export function Tables({ fixed, open, initial, onError }: Props) {
  const [list, setList] = useState<[string, number][]>([]);
  const [name, setName] = useState(fixed ?? open ?? "");
  const [find, setFind] = useState("");

  useEffect(() => {
    if (!fixed) api.tables().then(setList, (e) => onError(String(e)));
  }, []);

  const wanted = find.trim().toLowerCase();
  const visible = list
    .filter(([t]) => `${label(t)} ${t}`.toLowerCase().includes(wanted))
    .sort((a, b) => label(a[0]).localeCompare(label(b[0])));

  return (
    <section className="split">
      {!fixed && (
        <nav className="list">
          <input placeholder="Find a table" aria-label="Find a table" value={find} onChange={(e) => setFind(e.target.value)} />
          {visible.map(([t, n]) => (
            <button key={t} title={t} className={t === name ? "selected" : undefined} onClick={() => setName(t)}>
              <span>{label(t)}</span><span>{n.toLocaleString()}</span>
            </button>
          ))}
        </nav>
      )}
      {name
        ? <DataView key={name} source={name} initial={name === (fixed ?? open) ? initial : undefined} onError={onError} />
        : <p className="note">Choose a table.</p>}
    </section>
  );
}
