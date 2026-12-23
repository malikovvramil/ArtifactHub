import { useEffect, useRef, useState } from "react";
import { api, listen, pick, type Found, type MemoryPlugin } from "./api";
import { stopVt } from "./vt";
import { Busy } from "./Busy";

// Outside the component, so it runs when the log appears and not on every line.
const reveal = (log: HTMLElement | null) => log?.scrollIntoView({ block: "nearest" });

type Props = {
  folder: string;
  setFolder: (s: string) => void;
  evidence: string;
  setEvidence: (s: string) => void;
  onError: (s: string) => void;
  onOpened: (next?: "Overview" | "Artifacts" | "Case") => void;
};

export function CaseScreen({ folder, setFolder, evidence, setEvidence, onError, onOpened }: Props) {
  const [found, setFound] = useState<Found[]>([]);
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [log, setLog] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  // "Cancel" is offered for a job, not for merely opening a case.
  const [job, setJob] = useState<"" | "running" | "stopping">("");
  const [failed, setFailed] = useState<string[]>([]);
  // Cancel pressed before the job itself has started.
  const stopped = useRef(false);
  const [plugins, setPlugins] = useState<MemoryPlugin[]>([]);
  const [wanted, setWanted] = useState<Set<string>>(new Set());
  const [image, setImage] = useState("");
  const [pagefile, setPagefile] = useState("");
  const [offline, setOffline] = useState(() => localStorage.getItem("memoryOffline") === "true");

  const mine = useRef(false);

  useEffect(() => {
    api.memoryPlugins().then((list) => {
      setPlugins(list);
      setWanted(new Set(list.filter((p) => p.quick).map((p) => p.id)));
    }, (e) => onError(String(e)));
  }, []);
  // A memory image belongs to the case folder it was opened with.
  useEffect(() => { setImage(""); setPagefile(""); setLog([]); setFailed([]); }, [folder]);

  useEffect(() => {
    // Other screens report progress on the same channel.
    const stop = listen<string>("progress", (e) => mine.current && setLog((l) => [...l.slice(-300), e.payload]));
    return () => void stop.then((f) => f());
  }, []);

  // A scan belongs to the folder and evidence it was made with.
  useEffect(() => setFound([]), [folder, evidence]);

  const work = async (task: () => Promise<void>, cancellable = false) => {
    setBusy(true);
    setJob(cancellable ? "running" : "");
    setFailed([]);
    stopped.current = false;
    mine.current = true;
    onError("");
    // Its list belongs to the case as it was.
    stopVt();
    try {
      await task();
    } catch (e) {
      onError(String(e));
    }
    mine.current = false;
    setBusy(false);
    setJob("");
  };

  const cancel = () => {
    stopped.current = true;
    setJob("stopping");
    api.cancel().catch((e) => onError(String(e)));
  };

  // With something failed or skipped the screen stays here, beside the log.
  const done = (problems: string[], next?: "Artifacts") => {
    setFailed(problems);
    onOpened(problems.length ? "Case" : next);
  };

  const openExisting = () =>
    work(async () => {
      const known = await api.openCase(folder);
      if (known) setEvidence(known);
      const [memory, swap] = await api.caseMemory();
      setImage(memory);
      setPagefile(swap);
      onOpened();
    });

  const analyse = () =>
    work(async () => {
      setLog([]);
      await api.openCase(folder, true);
      if (stopped.current) return;
      done(await api.memoryRun(image, pagefile, [...wanted], offline), "Artifacts");
    }, true);

  const chooseFile = async (current: string, set: (s: string) => void, name: string, extensions: string[]) => {
    const path = await pick({ defaultPath: current || undefined, filters: [{ name, extensions }, { name: "All files", extensions: ["*"] }] });
    if (typeof path === "string") set(path);
  };

  const checklist = (list: MemoryPlugin[]) => (
    <div className="checks">
      {list.map((p) => (
        <label key={p.id} className="check">
          <input
            type="checkbox"
            disabled={busy || p.id === "info"}
            checked={p.id === "info" || wanted.has(p.id)}
            onChange={(e) => {
              const next = new Set(wanted);
              if (e.target.checked) next.add(p.id);
              else next.delete(p.id);
              setWanted(next);
            }}
          />
          {p.name}
        </label>
      ))}
    </div>
  );

  const scan = () =>
    work(async () => {
      await api.openCase(folder, true);
      if (stopped.current) return;
      const list = await api.scan(evidence);
      setFound(list);
      setChosen(new Set(list.filter((f) => f.count > 0 && !f.optional).map((f) => f.id)));
    }, true);

  const run = () =>
    work(async () => {
      setLog([]);
      done(await api.run(evidence, [...chosen]));
    }, true);

  const browse = async (directory: boolean) => {
    const path = await pick({ directory, defaultPath: evidence || undefined, filters: directory ? undefined : [{ name: "Image", extensions: ["ad1", "e01", "dd", "raw", "img", "001"] }] });
    if (typeof path === "string") setEvidence(path);
  };

  return (
    <section className="page">
      <label>
        Case folder
        <div className="row">
          <input value={folder} disabled={busy} onChange={(e) => setFolder(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && folder && !busy && openExisting()} />
          <button disabled={busy} onClick={() => pick({ directory: true, defaultPath: folder || undefined }).then((p) => typeof p === "string" && setFolder(p))}>Browse…</button>
          <button className="primary" disabled={busy || !folder} onClick={openExisting}>Open</button>
        </div>
      </label>
      <label>
        Evidence (AD1 image, E01 or raw disk image, or triage folder)
        <div className="row">
          <input value={evidence} disabled={busy} onChange={(e) => setEvidence(e.target.value)} />
          <button disabled={busy} onClick={() => browse(false)}>Image…</button>
          <button disabled={busy} onClick={() => browse(true)}>Folder…</button>
          <button className="primary" disabled={busy || !folder || !evidence} onClick={scan}>Scan</button>
        </div>
      </label>

      {found.length > 0 && (
        <>
          <table className="tools">
            <thead><tr><th>Parse</th><th>Tool</th><th>Matching files</th></tr></thead>
            <tbody>
              {found.map((f) => (
                <tr key={f.id} className={f.count ? undefined : "muted"}>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={f.name}
                      disabled={!f.count || busy}
                      checked={chosen.has(f.id)}
                      onChange={(e) => {
                        const next = new Set(chosen);
                        if (e.target.checked) next.add(f.id);
                        else next.delete(f.id);
                        setChosen(next);
                      }}
                    />
                  </td>
                  <td>{f.name}</td>
                  <td>{f.count || "none in this evidence"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <button className="primary" disabled={busy || chosen.size === 0} onClick={run}>
            {busy ? "Working…" : "Run selected tools"}
          </button>
        </>
      )}

      <label>
        Memory (RAM image), with or without the disk above
        <div className="row">
          <input value={image} disabled={busy} onChange={(e) => setImage(e.target.value)} />
          <button disabled={busy} onClick={() => chooseFile(image, setImage, "Memory image", ["mem", "raw", "vmem", "dmp", "lime", "bin"])}>Image…</button>
        </div>
      </label>
      {image && (
        <>
          <label>
            Pagefile (optional)
            <div className="row">
              <input value={pagefile} disabled={busy} onChange={(e) => setPagefile(e.target.value)} />
              <button disabled={busy} onClick={() => chooseFile(pagefile, setPagefile, "Pagefile", ["sys"])}>File…</button>
            </div>
          </label>
          {checklist(plugins.filter((p) => p.quick))}
          <details>
            <summary>More plugins</summary>
            {[...new Set(plugins.filter((p) => !p.quick).map((p) => p.group))].map((group) => (
              <div key={group}>
                <strong>{group}</strong>
                {checklist(plugins.filter((p) => !p.quick && p.group === group))}
              </div>
            ))}
          </details>
          <label className="check" title="Without this, Windows symbol files are fetched from Microsoft the first time. Only their name and ID are sent.">
            <input type="checkbox" checked={offline} disabled={busy}
              onChange={(e) => { setOffline(e.target.checked); localStorage.setItem("memoryOffline", String(e.target.checked)); }} />
            Offline: do not download Windows symbols
          </label>
          <button className="primary" disabled={busy || !folder} onClick={analyse}>
            {busy ? "Working…" : "Analyse memory"}
          </button>
        </>
      )}
      {failed.length > 0 && (
        <div className="error" role="alert" ref={reveal}>
          <strong>Failed or skipped:</strong>
          <ul>{failed.map((f, i) => <li key={i}>{f}</li>)}</ul>
        </div>
      )}
      {/* The log sits under the button that was pressed, often below the fold: bring it into view once. */}
      {log.length > 0 && <pre className="log" ref={reveal}>{[...log].reverse().join("\n")}</pre>}
      {/* Stays in sight wherever the page is scrolled. */}
      {busy && <Busy label="Working…" line={log[log.length - 1]} onCancel={job ? cancel : undefined} cancelling={job === "stopping"} />}
    </section>
  );
}
