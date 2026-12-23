import { useContext, useEffect, useState } from "react";
import { api, listen, type DumpKind, type Sample, type Zipped } from "./api";
import { OpenFile } from "./context";
import { Busy } from "./Busy";

const files = (n: number) => `${n} file${n === 1 ? "" : "s"}`;

const KINDS: [DumpKind, string][] = [
  ["file", "A file, by its filescan offset"],
  ["program", "Program of a process, by PID"],
  ["injected", "Injected code of a process, by PID"],
  ["dlls", "DLLs of a process, by PID"],
  ["memory", "All memory of a process, by PID"],
];

/** Files set aside to be examined elsewhere. Nothing on this screen opens or runs them. */
export function Samples({ active, onError }: { active: boolean; onError: (s: string) => void }) {
  const [list, setList] = useState<Sample[]>([]);
  const [kind, setKind] = useState<DumpKind>("file");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState("");
  const [note, setNote] = useState("");
  const [log, setLog] = useState<string[]>([]);
  const [zip, setZip] = useState<Zipped>();
  const openFile = useContext(OpenFile);

  const load = () => api.samples().then(setList, (e) => onError(String(e)));
  useEffect(() => {
    if (active) load();
  }, [active]);

  const work = (label: string, task: () => Promise<string>) => {
    setBusy(label);
    setNote("");
    setLog([]);
    setZip(undefined);
    onError("");
    let stop: (() => void) | undefined;
    listen<string>("progress", (e) => setLog((l) => [...l.slice(-30), e.payload]))
      .then((off) => {
        stop = off;
        return task();
      })
      .then(setNote, (e) => onError(String(e)))
      .finally(() => {
        stop?.();
        setBusy("");
        load();
      });
  };

  return (
    <section className="page">
      <p className="note">
        Files to examine on a malware analysis machine. They are saved as one ZIP with the password <strong>infected</strong>.
        ArtifactHub does not run them. Antivirus on this computer may remove malicious ones.
      </p>
      <div className="row">
        <button disabled={!!busy} title="Dumps the processes marked in the memory and disk comparison"
          onClick={() => work("Collecting…", async () => `${files(await api.samplesCollect())} added.`)}>
          Collect what stands out
        </button>
        <button className="primary" disabled={!!busy || list.length === 0}
          onClick={() => work("Writing the ZIP…", async () => {
            const made = await api.samplesExport();
            setZip(made);
            return "";
          })}>
          Save ZIP ({list.length})
        </button>
        <button onClick={() => api.samplesFolder().catch((e) => onError(String(e)))}>Open ZIP folder</button>
      </div>
      <form className="row" onSubmit={(e) => {
        e.preventDefault();
        work("Dumping from the memory image…", async () => `${files((await api.memoryDump(kind, value)).length)} dumped.`);
      }}>
        <select aria-label="What to dump" value={kind} onChange={(e) => setKind(e.target.value as DumpKind)}>
          {KINDS.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select>
        <input aria-label={kind === "file" ? "Offset" : "PID"} placeholder={kind === "file" ? "Offset: 0x53406c0" : "PID: 1234"}
          value={value} onChange={(e) => setValue(e.target.value)} />
        <button disabled={!!busy || !value.trim()}>Dump from memory</button>
      </form>
      {busy && <Busy label={busy} line={log[log.length - 1]} onCancel={() => api.cancel().catch((e) => onError(String(e)))} />}
      {note && <p className="note" role="status">{note}</p>}
      {zip && (
        <p className="note" role="status">
          {files(zip.files)} saved to {zip.path}
          {zip.missing.length > 0 && ` Not included, no longer readable: ${zip.missing.join(", ")}`}
        </p>
      )}
      {log.length > 0 && <pre className="log">{[...log].reverse().join("\n")}</pre>}
      {list.length === 0 ? (
        <p className="note">Nothing yet. Right-click a file or a memory row in any table, or dump above.</p>
      ) : (
        <table className="samples">
          <thead><tr><th>File</th><th>From</th><th>Bytes</th><th>SHA-256</th><th></th></tr></thead>
          <tbody>
            {list.map((s) => (
              <tr key={s.path}>
                <td title={s.path}>{s.path.split("/").pop()}</td>
                <td title={s.origin}>{s.origin}</td>
                <td>{s.size.toLocaleString()}</td>
                <td>{s.sha256}</td>
                <td>
                  <button onClick={() => openFile(s.path)}>View</button>
                  <button disabled={!!busy} onClick={() => api.sampleRemove(s.path).then(() => { setZip(undefined); load(); }, (e) => onError(String(e)))}>Remove</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
