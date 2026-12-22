import { useContext } from "react";
import { OpenFile, SearchEverywhere, Trace } from "./context";
import { filePath, traceAs } from "./trace";

export type Entry = [string, string | null];

/** Every value of one row, each one copyable and searchable across all tables. */
export function Fields({ entries }: { entries: Entry[] }) {
  const search = useContext(SearchEverywhere);
  const trace = useContext(Trace);
  const openFile = useContext(OpenFile);
  const follow = (name: string, value: string) => {
    const as = traceAs(name, value);
    if (as) trace(as.kind, as.value);
  };
  return (
    <dl>
      {entries.map(([name, value]) => value && (
        <div key={name}>
          <dt>{name}</dt>
          <dd className={value.includes("\n") || value.length > 300 ? "long" : undefined}>{value}</dd>
          <div className="row actions">
            {filePath(name, value) && <button onClick={() => openFile(filePath(name, value)!)}>Open file</button>}
            <button onClick={() => navigator.clipboard.writeText(value)}>Copy</button>
            {value.length <= 200 && <button onClick={() => search(value)}>Find everywhere</button>}
            {traceAs(name, value) && <button onClick={() => follow(name, value)}>Trace</button>}
          </div>
        </div>
      ))}
    </dl>
  );
}

export function Detail({ entries, onClose }: { entries: Entry[]; onClose: () => void }) {
  return (
    <aside>
      <button onClick={onClose}>Close</button>
      <Fields entries={entries} />
    </aside>
  );
}
