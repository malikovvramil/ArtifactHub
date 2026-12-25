import { api } from "../api";
import { DataTable, type Column } from "../DataTable";
import { CopyButton, useLoad, useTimeText, Waiting } from "./common";

const COLUMNS: Column<string[]>[] = [
  { id: "Name", className: "detail-name", cell: ([name]) => name },
  { id: "Value", className: "detail-value", cell: ([, value]) => value },
  // No visible heading; the column menu calls it "Copy".
  { id: "Copy", head: <span role="img" aria-label="Copy" />, cell: ([, value]) => <CopyButton text={value} /> },
];

/** Hashes, picture data and document properties. */
export function DetailsView({ path }: { path: string }) {
  const { data: details, error } = useLoad(() => api.fileDetails(path), path);
  const timeText = useTimeText();
  if (!details) return <Waiting error={error} />;
  const data = details.map(([name, value]) => [name, timeText(value)]);
  if (data.length === 0) return <p className="note">No details were found for this file.</p>;
  return (
    <>
      <div className="viewer-bar">
        <CopyButton text={data.map(([name, value]) => `${name}: ${value}`).join("\n")} label="Copy all" />
      </div>
      <div className="grid">
        <DataTable name="details" className="details" columns={COLUMNS} rows={data} />
      </div>
    </>
  );
}
