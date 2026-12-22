import { useContext } from "react";
import { DecodeValue, OpenFile, SearchEverywhere, Trace } from "./context";
import { markUtc, useTime } from "./time";
import { filePath, traceAs } from "./trace";

export type Entry = [string, string | null];

/** Every value of one row, each one copyable and searchable across all tables. */
export function Fields({ entries }: { entries: Entry[] }) {
  const search = useContext(SearchEverywhere);
  const trace = useContext(Trace);
  const openFile = useContext(OpenFile);
  const decode = useContext(DecodeValue);
  const time = useTime();
  const follow = (name: string, value: string) => {
    const as = traceAs(name, value);
    if (as) trace(as.kind, as.value);
  };
  return (
    <dl>
      {entries.map(([name, value]) => {
        if (!value) return null;
        const shown = time.show(value, name);
        const zone = time.tag(name, [value]);
        return (
          <div key={name}>
            <dt>{name}{zone && <span className="zone">{zone}</span>}</dt>
            <dd className={value.includes("\n") || value.length > 300 ? "long" : undefined}>{shown}</dd>
            <div className="row actions">
              {filePath(name, value) && <button onClick={() => openFile(filePath(name, value)!)}>Open file</button>}
              <button onClick={() => navigator.clipboard.writeText(shown)}>Copy</button>
              {shown !== value && <button title={value} onClick={() => navigator.clipboard.writeText(value)}>Copy UTC</button>}
              {value.length <= 200 && <button onClick={() => search(value)}>Find everywhere</button>}
              {traceAs(name, value) && <button onClick={() => follow(name, value)}>Trace</button>}
              <button onClick={() => decode(markUtc(value, name))}>Decode</button>
            </div>
          </div>
        );
      })}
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
