import { api } from "../api";
import { CopyButton, useLoad, Waiting } from "./common";

/** The words of a PDF or Office file. */
export function DocumentView({ path }: { path: string }) {
  const { data, error } = useLoad(() => api.fileDocument(path), path);
  if (data === undefined) return <Waiting error={error} />;
  if (data === null) return <p className="note">No text can be read from this format. Try Strings or Hex.</p>;
  return (
    <>
      <div className="viewer-bar">
        <span>Text only: layout and pictures are not shown.</span>
        <CopyButton text={data} label="Copy all" disabled={!data} />
      </div>
      {data.trim() ? <pre className="viewer-content wrapped" tabIndex={0}>{data}</pre>
        : <p className="note">No text was found. The pages may be pictures, such as a scan.</p>}
    </>
  );
}
