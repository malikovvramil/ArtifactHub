import { useMemo, useState } from "react";
import { api } from "../api";
import { useLoad, Waiting } from "./common";
import { format, formatKind } from "./format";

export function TextView({ path }: { path: string }) {
  const { data, error } = useLoad(() => api.fileText(path), path);
  const [formatted, setFormatted] = useState(false);
  const kind = useMemo(() => (data ? formatKind(data.text) : null), [data]);
  const pretty = useMemo(() => (data && kind && formatted ? format(data.text, kind, data.truncated) : null), [data, kind, formatted]);

  if (!data) return <Waiting error={error} />;
  return (
    <>
      {kind && (
        <div className="viewer-bar">
          <button className={formatted ? "selected" : undefined} aria-pressed={formatted} onClick={() => setFormatted(!formatted)}>Format {kind}</button>
          {formatted && (
            <span role="status">
              {pretty === null ? `This is not valid ${kind}; it is shown as it is.` : "Line breaks and spacing are changed for reading; switch off to see the file as it is."}
            </span>
          )}
        </div>
      )}
      {data.truncated && <p className="viewer-bar">Only the beginning of the file is shown. Use Hex or Save a copy for the rest.</p>}
      {/[^\0\s]/.test(data.text)
        ? <pre className="viewer-content wrapped" tabIndex={0}>{pretty ?? data.text}</pre>
        : <p className="note">{data.text ? "Only zero bytes or blank characters here; see Hex." : "No text to show."}</p>}
    </>
  );
}
