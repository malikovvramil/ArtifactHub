import { useEffect, useState } from "react";
import { api, type VtReport } from "./api";
import { startVt, stopVt, useVt } from "./vt";

const minutes = (files: number) => Math.max(1, Math.ceil((files * 15.5) / 60));

/** The side panel: enter a key, then ask about one file or about every unsigned one. */
export function VirusTotal({ file, onClose }: { file?: string; onClose: () => void }) {
  const batch = useVt();
  const [hasKey, setHasKey] = useState<boolean>();
  const [key, setKey] = useState("");
  const [pending, setPending] = useState<[string, string][]>();
  const [answer, setAnswer] = useState<[string, VtReport]>();
  const [error, setError] = useState("");

  useEffect(() => void api.vtHasKey().then(setHasKey, (e) => setError(String(e))), []);

  useEffect(() => {
    if (!hasKey || !file) return;
    let current = true;
    api.vtFile(file).then((a) => current && setAnswer(a), (e) => current && setError(String(e)));
    return () => void (current = false);
  }, [hasKey, file]);

  useEffect(() => {
    if (!hasKey || file || batch.running) return;
    api.vtPending().then((list) => (setPending(list), setError("")), (e) => (setPending(undefined), setError(String(e))));
  }, [hasKey, file, batch.running]);

  const save = () =>
    api.vtSetKey(key).then(() => {
      setKey("");
      setError("");
      setHasKey(true);
    }, (e) => setError(String(e)));

  const report = answer?.[1];

  return (
    <div className="facets">
      <div className="row">
        <strong>VirusTotal</strong>
        <button onClick={onClose}>Close</button>
      </div>
      <p className="note">Only a file's SHA-256 is sent. Files are never uploaded.</p>

      {hasKey === false && (
        <>
          <p className="note">
            Paste your own API key. It is kept encrypted for your Windows account. A free key allows 4 lookups a minute and
            500 a day, and may not be used for business work.
          </p>
          <input type="password" aria-label="VirusTotal API key" placeholder="API key" value={key} autoComplete="off"
            onChange={(e) => setKey(e.target.value)} onKeyDown={(e) => e.key === "Enter" && key && save()} />
          <button className="primary" disabled={!key} onClick={save}>Save key</button>
        </>
      )}

      {hasKey && file && (
        <>
          <p className="note" title={file}>{file}</p>
          {!report && !error && <p className="note" role="status">Asking… this can take a few seconds.</p>}
          {report && (
            <p role="status">
              <strong>
                {report.result === "detected" && `Detected by ${report.detections} of ${report.engines} engines`}
                {report.result === "not detected" && `Not detected by any of ${report.engines} engines`}
                {report.result === "unknown" && "VirusTotal has no result for this file"}
              </strong>
            </p>
          )}
          {report?.name && <p className="note">Known there as {report.name}</p>}
          {report && report.scanned > 0 && <p className="note">Scanned {new Date(report.scanned * 1000).toISOString().slice(0, 10)}</p>}
          {answer && <p className="note">SHA-256 {answer[0]}</p>}
        </>
      )}

      {hasKey && !file && (
        <>
          {batch.running ? (
            <>
              <p role="status">Asked {batch.done} of {batch.total}, about {minutes(batch.total - batch.done)} min left.</p>
              <button onClick={stopVt}>Stop</button>
            </>
          ) : (
            pending && (
              <>
                <p className="note">
                  {pending.length
                    ? `${pending.length} files without a valid signature have not been asked about; about ${minutes(pending.length)} min.`
                    : "Every file without a valid signature has been asked about."}
                  {pending.length > 500 && " A free key stops at 500 a day."}
                </p>
                <button className="primary" disabled={!pending.length} onClick={() => startVt(pending)}>Check them</button>
              </>
            )
          )}
          {batch.done > 0 && (
            <p className="note">
              {batch.done} answered: {batch.detected.length} detected, {batch.unknown} unknown. All are in the VirusTotal table
              under Artifacts.
            </p>
          )}
          {batch.detected.map((line) => <p className="note" key={line}>{line}</p>)}
          {batch.error && <p className="note" role="alert">{batch.error}</p>}
        </>
      )}

      {error && <p className="note" role="alert">{error}</p>}
      {hasKey && (
        <button disabled={batch.running} onClick={() => api.vtForgetKey().then(() => setHasKey(false), (e) => setError(String(e)))}>
          Remove my key
        </button>
      )}
    </div>
  );
}
