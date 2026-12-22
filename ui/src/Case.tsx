import { useEffect, useState } from "react";
import { api, listen, pick, type Found } from "./api";
import { stopVt } from "./vt";

type Props = {
  folder: string;
  setFolder: (s: string) => void;
  evidence: string;
  setEvidence: (s: string) => void;
  onError: (s: string) => void;
  onOpened: () => void;
};

export function CaseScreen({ folder, setFolder, evidence, setEvidence, onError, onOpened }: Props) {
  const [found, setFound] = useState<Found[]>([]);
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [log, setLog] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const stop = listen<string>("progress", (e) => setLog((l) => [...l.slice(-300), e.payload]));
    return () => void stop.then((f) => f());
  }, []);

  // A scan belongs to the folder and evidence it was made with.
  useEffect(() => setFound([]), [folder, evidence]);

  const work = async (task: () => Promise<void>) => {
    setBusy(true);
    onError("");
    // Its list belongs to the case as it was.
    stopVt();
    try {
      await task();
    } catch (e) {
      onError(String(e));
    }
    setBusy(false);
  };

  const openExisting = () =>
    work(async () => {
      const known = await api.openCase(folder);
      if (known) setEvidence(known);
      onOpened();
    });

  const scan = () =>
    work(async () => {
      await api.openCase(folder);
      const list = await api.scan(evidence);
      setFound(list);
      setChosen(new Set(list.filter((f) => f.count > 0 && !f.optional).map((f) => f.id)));
    });

  const run = () =>
    work(async () => {
      setLog([]);
      await api.run(evidence, [...chosen]);
      onOpened();
    });

  const browse = async (directory: boolean) => {
    const path = await pick({ directory, defaultPath: evidence || undefined, filters: directory ? undefined : [{ name: "Image", extensions: ["ad1", "e01", "dd", "raw", "img", "001"] }] });
    if (typeof path === "string") setEvidence(path);
  };

  return (
    <section className="page">
      <label>
        Case folder
        <div className="row">
          <input value={folder} onChange={(e) => setFolder(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && folder && !busy && openExisting()} />
          <button onClick={() => pick({ directory: true, defaultPath: folder || undefined }).then((p) => typeof p === "string" && setFolder(p))}>Browse…</button>
          <button className="primary" disabled={busy || !folder} onClick={openExisting}>Open</button>
        </div>
      </label>
      <label>
        Evidence (AD1 image, E01 or raw disk image, or triage folder)
        <div className="row">
          <input value={evidence} onChange={(e) => setEvidence(e.target.value)} />
          <button onClick={() => browse(false)}>Image…</button>
          <button onClick={() => browse(true)}>Folder…</button>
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
      {log.length > 0 && <pre className="log">{[...log].reverse().join("\n")}</pre>}
    </section>
  );
}
