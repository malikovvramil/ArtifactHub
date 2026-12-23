import { useState, type ReactNode } from "react";
import { api, type ArchiveEntry } from "../api";
import { DataTable, type Column } from "../DataTable";
import { useLoad, useTimeText, Waiting } from "./common";

const SHOWN = 2000;

type Inner = { path: string; from: string };
type Props = {
  path: string;
  name: string;
  /** Shows an opened entry over this list. */
  viewer: (path: string, from: string, onClose: () => void) => ReactNode;
};

/** What a ZIP or 7z holds; an entry opens in its own viewer on top. */
export function ArchiveView({ path, name, viewer }: Props) {
  const { data, error } = useLoad(() => api.archiveList(path), path);
  const [filter, setFilter] = useState("");
  const [opening, setOpening] = useState<number>();
  const [failed, setFailed] = useState("");
  const [inner, setInner] = useState<Inner>();
  const timeText = useTimeText();

  if (!data) return <Waiting error={error} />;

  // The position in the whole list is what the backend knows an entry by.
  const wanted = filter.toLowerCase();
  const found = data.entries
    .map((entry, index) => ({ entry, index }))
    .filter(({ entry }) => !wanted || entry.name.toLowerCase().includes(wanted));

  const open = (entry: ArchiveEntry, index: number) => {
    if (entry.folder || opening !== undefined) return;
    setOpening(index);
    setFailed("");
    api.archiveOpen(path, index).then(
      (where) => {
        setOpening(undefined);
        setInner({ path: where, from: `${name} › ${entry.name}` });
      },
      (e) => {
        setOpening(undefined);
        setFailed(`${entry.name}: ${entry.encrypted ? "this entry is encrypted. " : ""}${e}`);
      },
    );
  };

  const columns: Column<(typeof found)[number]>[] = [
    { id: "Name", className: "entry-name", cell: ({ entry }) => entry.name, td: ({ entry }) => ({ title: entry.name }) },
    { id: "Size (bytes)", className: "num", cell: ({ entry }) => (entry.folder ? "folder" : entry.size.toLocaleString()) },
    { id: "Modified", cell: ({ entry }) => timeText(entry.modified) },
    { id: "Encrypted", cell: ({ entry }) => (entry.encrypted ? "yes" : "") },
  ];

  return (
    <>
      <div className="viewer-bar">
        <input className="view-search wide-input" type="search" aria-label="Filter entries" placeholder="Filter by name…"
          value={filter} onChange={(e) => setFilter(e.target.value)} />
        <span role="status">
          {data.format} · {wanted ? `${found.length.toLocaleString()} of ` : ""}{data.entries.length.toLocaleString()} entries
          {found.length > SHOWN && `, first ${SHOWN.toLocaleString()} shown (filter to reach the rest)`}
          {opening !== undefined && " · Opening…"}
        </span>
      </div>
      {data.note && <p className="viewer-bar">{data.note}</p>}
      {data.encrypted && <p className="viewer-bar"><strong>Contains encrypted data.</strong> Encrypted entries may not open.</p>}
      {failed && <p className="error" role="alert">{failed}</p>}
      <div className="grid">
        <DataTable name="archive" columns={columns} rows={found.slice(0, SHOWN)} rowKey={({ index }) => index}
          row={({ entry, index }) => ({
            className: entry.folder ? "muted" : "opens", tabIndex: entry.folder ? undefined : 0,
            title: entry.folder ? undefined : "Open", onClick: () => open(entry, index),
            onKeyDown: (e) => e.key === "Enter" && open(entry, index),
          })} />
        {found.length === 0 && <p className="note">{wanted ? "No entry matches." : "The archive is empty."}</p>}
      </div>
      {inner && viewer(inner.path, inner.from, () => setInner(undefined))}
    </>
  );
}
