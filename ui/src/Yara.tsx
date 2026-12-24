import { useEffect, useState } from "react";
import { api, listen, pick, type YaraNote, type YaraSummary } from "./api";
import { Busy } from "./Busy";
import { DataView } from "./DataView";

const count = (n: number) => n.toLocaleString();

/** Rules or files that were left out, folded away until asked for. */
function Notes({ title, total, notes }: { title: string; total: number; notes: YaraNote[] }) {
  if (total === 0) return null;
  return (
    <details className="note full">
      <summary>{title} ({count(total)})</summary>
      <ul>
        {notes.map((n, i) => (
          <li key={i}>{n.file}: {n.reason}</li>
        ))}
        {total > notes.length && <li>and {count(total - notes.length)} more</li>}
      </ul>
    </details>
  );
}

/** YARA rules over the evidence, the case's own files and its memory image. */
export function Yara({ onError }: { onError: (s: string) => void }) {
  // Empty: the bundled rules.
  const [rules, setRules] = useState(() => localStorage.getItem("yaraRules") ?? "");
  const [summary, setSummary] = useState<YaraSummary>();
  const [running, setRunning] = useState(false);
  const [line, setLine] = useState("");
  // A new number reads the table again.
  const [ran, setRan] = useState(0);

  useEffect(() => {
    api.yaraLast().then((last) => setSummary(last ?? undefined), (e) => onError(String(e)));
  }, []);

  const use = (path: string) => {
    setRules(path);
    localStorage.setItem("yaraRules", path);
  };
  const choose = (directory: boolean) =>
    pick({ directory, filters: directory ? undefined : [{ name: "YARA rules", extensions: ["yar", "yara"] }] })
      .then((path) => typeof path === "string" && use(path));

  const run = () => {
    setRunning(true);
    setLine("");
    onError("");
    let stop: (() => void) | undefined;
    listen<string>("progress", (e) => setLine(e.payload))
      .then((off) => {
        stop = off;
        return api.yaraRun(rules);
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
        <button disabled={running} onClick={() => choose(false)}>Rules file…</button>
        <button disabled={running} onClick={() => choose(true)}>Rules folder…</button>
        {rules && <button disabled={running} onClick={() => use("")}>Bundled rules</button>}
        <button className="primary" disabled={running} onClick={run}>Scan</button>
        <span className="note" title={rules}>{rules || "Bundled rules (YARA Forge core)"}</span>
        {summary && (
          <>
            <p className="note full" role="status" title={summary.rules_from || "Bundled rules"}>
              Last scan: {count(summary.hits)} hits from {count(summary.matched)} of {count(summary.rules)} rules in{" "}
              {count(summary.scanned)} files.
              {summary.dropped > 0 && ` ${count(summary.dropped)} more hits were not kept: too many.`}
            </p>
            {summary.problems.length > 0 && <p className="error full" role="alert">{summary.problems.join("; ")}</p>}
            <Notes title="Rules not compiled" total={summary.rule_errors.length} notes={summary.rule_errors} />
            <Notes title="Files not scanned" total={summary.too_large + summary.unreadable + summary.timed_out} notes={summary.skipped} />
          </>
        )}
      </div>
      {summary
        ? <DataView key={ran} source="yara_hits" onError={onError} />
        : (
          <div className="grid">
            <p className="note">
              Checks the files of the evidence, those added or dumped into the case and its memory image against YARA
              rules. Evidence files are read into memory only.
            </p>
          </div>
        )}
      {running && <Busy label="Scanning…" line={line} onCancel={() => api.cancel().catch((e) => onError(String(e)))} />}
    </div>
  );
}
