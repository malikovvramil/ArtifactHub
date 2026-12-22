import { useEffect, useState } from "react";
import { api, type Filter } from "./api";
import { DataView } from "./DataView";

type Props = { fixed?: string; open?: string; initial?: Partial<Filter>; onError: (s: string) => void };

export function Tables({ fixed, open, initial, onError }: Props) {
  const [list, setList] = useState<[string, number][]>([]);
  const [name, setName] = useState(fixed ?? open ?? "");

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
      {name ? <DataView key={name} source={name} initial={initial} onError={onError} /> : <p className="note">Choose a table.</p>}
    </section>
  );
}
