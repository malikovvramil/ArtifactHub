import { useContext } from "react";
import { MenuButton, type MenuEntry } from "./Menu";
import { DecodeValue, FollowStream, OpenFile, SearchEverywhere, Trace } from "./context";
import { follows } from "./StreamView";
import { readable, scriptOf } from "./ScriptView";
import { ViewText } from "./context";
import { markUtc, useTime } from "./time";
import { filePath, traceAs } from "./trace";
import "./timeline.css";

export type Entry = [string, string | null];

/** Every value of one row, each one copyable and searchable across all tables. */
export function Fields({ entries }: { entries: Entry[] }) {
  const search = useContext(SearchEverywhere);
  const trace = useContext(Trace);
  const openFile = useContext(OpenFile);
  const decode = useContext(DecodeValue);
  const followStream = useContext(FollowStream);
  const time = useTime();
  const view = useContext(ViewText);
  const row = Object.fromEntries(entries);
  const script = scriptOf(row);
  /** Everything that can be done with one field's value. */
  const actions = (name: string, value: string, shown: string): MenuEntry[] => {
    const path = filePath(name, value);
    const as = traceAs(name, value);
    return [
      !!path && { label: "Open file", run: () => openFile(path) },
      { label: "Copy", run: () => navigator.clipboard.writeText(shown) },
      shown !== value && { label: "Copy UTC", title: value, run: () => navigator.clipboard.writeText(value) },
      value.length <= 200 && { label: "Find everywhere", run: () => search(value) },
      as && { label: "Trace", run: () => trace(as.kind, as.value) },
      name === "WiresharkFilter" && {
        label: "Follow stream",
        items: follows(row).map(([label, what]) => ({ label, run: () => followStream(what) })),
      },
      { label: "Decode", run: () => decode(markUtc(value, name)) },
      (value.length > 300 || value.includes("\n")) && { label: "View full", run: () => view({ title: name, text: readable(value) }) },
      name === "Payload" && !!script && { label: "Open whole script", run: () => view(script!) },
    ];
  };
  return (
    <dl>
      {entries.map(([name, value]) => {
        if (!value) return null;
        const shown = time.show(value, name);
        const zone = time.tag(name, [value]);
        // The table's cell holds only a piece of the script, so nothing acts on it.
        if (name === "Script" && row.ScriptBlockId && script) {
          return (
            <div key={name}>
              <dt>Script (a piece of it)</dt>
              <dd className="long">{value}</dd>
              <div className="row actions"><button onClick={() => view(script)}>Open script</button></div>
            </div>
          );
        }
        return (
          <div key={name}>
            <dt className="tl-field">
              <span>{name}{zone && <span className="zone">{zone}</span>}</span>
              <button type="button" aria-label={`Copy ${name}`} onClick={() => navigator.clipboard.writeText(shown)}>Copy</button>
              <MenuButton label="⋯" title={`More for ${name}`} items={actions(name, value, shown)} />
            </dt>
            <dd className={value.includes("\n") || value.length > 300 ? "long" : undefined}>{shown}</dd>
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
