import { useDeferredValue, useMemo, useState } from "react";
import { api } from "../api";
import { CopyButton, useLoad, Waiting } from "./common";

// More lines than this make the screen slow; the filter reaches the rest.
const SHOWN = 20000;

/** Readable runs of characters found anywhere in the file. */
export function StringsView({ path }: { path: string }) {
  const { data, error } = useLoad(() => api.fileStrings(path), path);
  const [filter, setFilter] = useState("");
  const wanted = useDeferredValue(filter).toLowerCase();
  const lines = useMemo(() => data?.text.split("\n").filter(Boolean) ?? [], [data]);
  const found = useMemo(() => (wanted ? lines.filter((line) => line.toLowerCase().includes(wanted)) : lines), [lines, wanted]);
  const shown = useMemo(() => found.slice(0, SHOWN).join("\n"), [found]);

  if (!data) return <Waiting error={error} />;
  return (
    <>
      <div className="viewer-bar">
        <input className="view-search wide-input" type="search" aria-label="Filter strings" placeholder="Show only lines containing…"
          value={filter} onChange={(e) => setFilter(e.target.value)} />
        <span role="status">
          {wanted ? `${found.length.toLocaleString()} of ${lines.length.toLocaleString()} lines` : `${lines.length.toLocaleString()} lines`}
          {found.length > SHOWN && `, first ${SHOWN.toLocaleString()} shown`}
        </span>
        <CopyButton text={shown} label="Copy shown" disabled={!shown} />
      </div>
      {data.truncated && <p className="viewer-bar">The list is cut short: not every string of the file is in it.</p>}
      {shown ? <pre className="viewer-content wrapped" tabIndex={0}>{shown}</pre>
        : <p className="note">{wanted ? "No line matches." : "No readable strings were found."}</p>}
    </>
  );
}
