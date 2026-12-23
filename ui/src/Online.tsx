import { useEffect, useState } from "react";
import { api, type MbReport, type Seen, type VtReport } from "./api";
import { startVt, stopVt, useVt } from "./vt";

type Service = "vt" | "mb" | "mhr";
const SERVICES: [Service, string][] = [["vt", "VirusTotal"], ["mb", "MalwareBazaar"], ["mhr", "Team Cymru"]];
const CHOSEN = "onlineServices";

const minutes = (files: number) => Math.max(1, Math.ceil((files * 15.5) / 60));
const day = (seconds: number) => new Date(seconds * 1000).toISOString().slice(0, 10);

const chosen = (): Service[] => {
  try {
    const list: unknown = JSON.parse(localStorage.getItem(CHOSEN) ?? "");
    return Array.isArray(list) ? list.filter((s): s is Service => SERVICES.some(([id]) => id === s)) : ["vt"];
  } catch {
    return ["vt"];
  }
};

const KEYS = {
  vt: {
    has: api.vtHasKey, save: api.vtSetKey, forget: api.vtForgetKey,
    hint: "A free VirusTotal key allows 4 lookups a minute and 500 a day, and may not be used for business work.",
  },
  mb: {
    has: api.mbHasKey, save: api.mbSetKey, forget: api.mbForgetKey,
    hint: "The Auth-Key comes free from auth.abuse.ch and is for not-for-profit use.",
  },
};

/** Asks for the service's key, or offers to remove it; tells its parent whether there is one. */
function Key({ of, onChange, locked }: { of: "vt" | "mb"; onChange?: (has: boolean) => void; locked?: boolean }) {
  const [has, setHas] = useState<boolean>();
  const [key, setKey] = useState("");
  const [error, setError] = useState("");
  const set = (next: boolean) => {
    setHas(next);
    setError("");
    onChange?.(next);
  };
  useEffect(() => void KEYS[of].has().then(set, (e) => setError(String(e))), []);
  const save = () => KEYS[of].save(key).then(() => (setKey(""), set(true)), (e) => setError(String(e)));
  return (
    <>
      {has === false && (
        <>
          <p className="note">{KEYS[of].hint} It is kept encrypted for your Windows account.</p>
          <input type="password" aria-label={`${of} API key`} placeholder="Paste your API key" value={key} autoComplete="off"
            onChange={(e) => setKey(e.target.value)} onKeyDown={(e) => e.key === "Enter" && key && save()} />
          <button className="primary" disabled={!key} onClick={save}>Save key</button>
        </>
      )}
      {has && (
        <button disabled={locked} onClick={() => KEYS[of].forget().then(() => set(false), (e) => setError(String(e)))}>
          Remove my key
        </button>
      )}
      {error && <p className="note" role="alert">{error}</p>}
    </>
  );
}

/** One request for the file on screen. */
function useAnswer<T>(ask: ((path: string) => Promise<T>) | undefined, file: string) {
  const [answer, setAnswer] = useState<T>();
  const [error, setError] = useState("");
  useEffect(() => {
    // Also when the key is removed: what it fetched leaves the screen with it.
    setAnswer(undefined);
    setError("");
    if (!ask) return;
    let current = true;
    ask(file).then((a) => current && setAnswer(a), (e) => current && setError(String(e)));
    return () => void (current = false);
  }, [!ask, file]);
  return { answer, error, waiting: !answer && !error };
}

function Waiting({ on, error }: { on: boolean; error: string }) {
  if (error) return <p className="note" role="alert">{error}</p>;
  return on ? <p className="note" role="status">Asking… this can take a few seconds.</p> : null;
}

function VtFile({ file }: { file: string }) {
  const [hasKey, setHasKey] = useState(false);
  const { answer, error, waiting } = useAnswer<[string, VtReport]>(hasKey ? api.vtFile : undefined, file);
  const report = answer?.[1];
  return (
    <>
      {hasKey && <Waiting on={waiting} error={error} />}
      {report && (
        <>
          <p role="status">
            <strong>
              {report.result === "detected" && `Detected by ${report.detections} of ${report.engines} engines`}
              {report.result === "not detected" && `Not detected by any of ${report.engines} engines`}
              {report.result === "unknown" && "VirusTotal has no result for this file"}
            </strong>
          </p>
          {report.threat && <p>Classified as {report.threat}</p>}
          {report.found.map((line) => <p className="note" key={line}>{line}</p>)}
          {report.name && <p className="note">Known there as {report.name}</p>}
          {report.scanned > 0 && <p className="note">Scanned {day(report.scanned)}</p>}
          <p className="note">SHA-256 {answer[0]}</p>
        </>
      )}
      <Key of="vt" onChange={setHasKey} />
    </>
  );
}

function MbFile({ file }: { file: string }) {
  const [hasKey, setHasKey] = useState(false);
  const { answer, error, waiting } = useAnswer<[string, MbReport]>(hasKey ? api.mbFile : undefined, file);
  const report = answer?.[1];
  return (
    <>
      {hasKey && <Waiting on={waiting} error={error} />}
      {report && (
        <>
          <p role="status">
            <strong>{report.result === "listed" ? "Listed as a malware sample" : "Not in MalwareBazaar"}</strong>
          </p>
          {report.result !== "listed" && <p className="note">It only collects malware, so this does not mean the file is clean.</p>}
          {report.family && <p>Family {report.family}</p>}
          {report.name && <p className="note">Known there as {report.name}</p>}
          {report.first_seen && <p className="note">First seen {report.first_seen}</p>}
          {report.tags && <p className="note">Tags: {report.tags}</p>}
        </>
      )}
      <Key of="mb" onChange={setHasKey} />
    </>
  );
}

function MhrFile({ file }: { file: string }) {
  const { answer, error, waiting } = useAnswer<[string, Seen | null]>(api.mhrFile, file);
  const seen = answer?.[1];
  return (
    <>
      <Waiting on={waiting} error={error} />
      {answer && (
        <>
          <p role="status">
            <strong>
              {!seen && "No data for this file"}
              {seen && seen.percent > 0 && `Detected by ${seen.percent}% of antivirus engines`}
              {seen && seen.percent === 0 && "Known, not detected"}
            </strong>
          </p>
          {seen && <p className="note">Last seen {day(seen.when)}</p>}
        </>
      )}
    </>
  );
}

/** Every unsigned program on VirusTotal, at the pace of a free key. */
function VtBatch() {
  const batch = useVt();
  const [hasKey, setHasKey] = useState(false);
  const [pending, setPending] = useState<[string, string][]>();
  const [error, setError] = useState("");
  useEffect(() => {
    if (!hasKey) {
      setPending(undefined);
      setError("");
    }
    if (!hasKey || batch.running) return;
    api.vtPending().then((list) => (setPending(list), setError("")), (e) => (setPending(undefined), setError(String(e))));
  }, [hasKey, batch.running]);
  return (
    <>
      {hasKey && batch.running && (
        <>
          <p role="status">Asked {batch.done} of {batch.total}, about {minutes(batch.total - batch.done)} min left.</p>
          <progress value={batch.done} max={batch.total} />
          <button onClick={stopVt}>Stop</button>
        </>
      )}
      {hasKey && !batch.running && pending && (
        <>
          <p className="note">
            {pending.length
              ? `${pending.length} files without a valid signature have not been asked about; about ${minutes(pending.length)} min.`
              : "Every file without a valid signature has been asked about."}
            {pending.length > 500 && " A free key stops at 500 a day."}
          </p>
          <button className="primary" disabled={!pending.length} onClick={() => startVt(pending)}>Check them</button>
        </>
      )}
      {batch.done > 0 && (
        <p className="note">
          {batch.done} answered: {batch.detected.length} detected, {batch.unknown} unknown. All are in the VirusTotal table under
          Artifacts, with the engines' names.
        </p>
      )}
      {batch.detected.map((line) => <p className="note" key={line}>{line}</p>)}
      {batch.error && <p className="note" role="alert">{batch.error}</p>}
      {error && <p className="note" role="alert">{error}</p>}
      <Key of="vt" onChange={setHasKey} locked={batch.running} />
    </>
  );
}

/** The side panel: the checks for one file, or the keys and the batch. */
export function Online({ file, onClose }: { file?: string; onClose: () => void }) {
  const [on, setOn] = useState(chosen);
  const tick = (id: Service, checked: boolean) => {
    const next = checked ? [...on, id] : on.filter((s) => s !== id);
    setOn(next);
    localStorage.setItem(CHOSEN, JSON.stringify(next));
  };

  return (
    <div className="facets">
      <div className="row">
        <strong>Online checks</strong>
        <button onClick={onClose}>Close</button>
      </div>
      <p className="note">Only a file's hash is sent, never the file.</p>

      {file ? (
        <>
          <p className="note" title={file}>{file}</p>
          {SERVICES.map(([id, name]) => (
            <section key={id}>
              <label className="check">
                <input type="checkbox" checked={on.includes(id)} onChange={(e) => tick(id, e.target.checked)} />
                {name}
              </label>
              {on.includes(id) && id === "vt" && <VtFile file={file} />}
              {on.includes(id) && id === "mb" && <MbFile file={file} />}
              {on.includes(id) && id === "mhr" && <MhrFile file={file} />}
            </section>
          ))}
          <p className="note">Team Cymru needs no key, is for non-commercial use, and the query is not encrypted.</p>
        </>
      ) : (
        <>
          <p className="note">Right-click any file and choose "Check online".</p>
          <section>
            <strong>VirusTotal</strong>
            <VtBatch />
          </section>
          <section>
            <strong>MalwareBazaar</strong>
            <Key of="mb" />
          </section>
          <p className="note">
            To check all programs with MalwareBazaar or Team Cymru, tick them in the Case tab and run.
          </p>
        </>
      )}
    </div>
  );
}
