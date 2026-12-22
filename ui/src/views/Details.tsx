import { api } from "../api";
import { CopyButton, useLoad, useTimeText, Waiting } from "./common";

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
        <table className="details">
          <thead><tr><th>Name</th><th>Value</th><th aria-label="Copy" /></tr></thead>
          <tbody>
            {data.map(([name, value], i) => (
              <tr key={i}>
                <td>{name}</td>
                <td>{value}</td>
                <td><CopyButton text={value} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
