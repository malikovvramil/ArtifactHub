import { useEffect, useState } from "react";
import { api, listen, pick, type SigmaNote, type SigmaSummary } from "./api";
import { Busy } from "./Busy";
import { DataView } from "./DataView";

const count = (n: number) => n.toLocaleString();

/** Rules that need a word, folded away until asked for. */
function Notes({ title, notes }: { title: string; notes: SigmaNote[] }) {
  if (notes.length === 0) return null;
  return (
    <details className="note full">
      <summary>{title} ({count(notes.length)})</summary>
      <ul>
        {notes.map((n, i) => (
          <li key={i} title={n.file}>{n.title}: {n.reason} <span>({n.file})</span></li>
        ))}
      </ul>
    </details>
  );
}

/** Sigma rules over the case's event logs: the bundled ones, or a folder of the examiner's. */
export function Sigma({ onError }: { onError: (s: string) => void }) {
  // Empty: the rules in tools\sigma\rules.
  const [folder, setFolder] = useState(() => localStorage.getItem("sigmaRules") ?? "");
  const [summary, setSummary] = useState<SigmaSummary>();
  const [running, setRunning] = useState(false);
  const [line, setLine] = useState("");
  // A new number reads the table again.
  const [ran, setRan] = useState(0);

  useEffect(() => {
    api.sigmaLast().then((last) => setSummary(last ?? undefined), (e) => onError(String(e)));
  }, []);

  const use = (path: string) => {
    setFolder(path);
    localStorage.setItem("sigmaRules", path);
  };
  const choose = () =>
    pick({ directory: true, defaultPath: folder || undefined }).then((path) => typeof path === "string" && use(path));

  const run = () => {
    setRunning(true);
    setLine("");
    onError("");
    let stop: (() => void) | undefined;
    listen<string>("progress", (e) => setLine(e.payload))
      .then((off) => {
        stop = off;
        return api.sigmaRun(folder);
      })
      .then((done) => { setSummary(done); setRan((n) => n + 1); }, (e) => onError(String(e)))
      .finally(() => {
        stop?.();
        setRunning(false);
      });
  };

  return (
    <div className="main">
      <div className="toolbar">
        <button disabled={running} onClick={choose}>Rules folder…</button>
        {folder && <button disabled={running} onClick={() => use("")}>Bundled rules</button>}
        <button className="primary" disabled={running} onClick={run}>Run rules</button>
        <span className="note" title={folder}>{folder || "Bundled rules (SigmaHQ core)"}</span>
        {summary && (
          <>
            <p className="note full" role="status" title={summary.folder}>
              Last run: {count(summary.hits)} hits from {count(summary.matched)} rules. {count(summary.tested)} of{" "}
              {count(summary.rules)} rules were tested on {count(summary.events)} events.
            </p>
            <Notes title="Rules not run" notes={summary.skipped} />
            <Notes title="Rules not fully judged" notes={summary.partial} />
            <Notes title="Rules with no events to test" notes={summary.idle} />
          </>
        )}
      </div>
      {summary
        ? <DataView key={ran} source="sigma_hits" onError={onError} />
        : (
          <div className="grid">
            <p className="note">Checks the case's parsed Windows event logs against Sigma rules.</p>
          </div>
        )}
      {running && <Busy label="Running the rules…" line={line} onCancel={() => api.cancel().catch((e) => onError(String(e)))} />}
    </div>
  );
}
