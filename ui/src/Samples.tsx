import { useContext, useEffect, useState } from "react";
import { api, listen, type DumpKind, type Sample, type Zipped } from "./api";
import { OpenFile } from "./context";
import { Busy } from "./Busy";
import { DataTable, type Column } from "./DataTable";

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
  // Undefined until the first answer, so that "Nothing yet" is not shown too early.
  const [list, setList] = useState<Sample[]>();
  const [memory, setMemory] = useState(false);
  const [kind, setKind] = useState<DumpKind>("file");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState("");
  const [note, setNote] = useState("");
  const [log, setLog] = useState<string[]>([]);
  const [zip, setZip] = useState<Zipped>();
  const openFile = useContext(OpenFile);

  const load = () => api.samples().then(setList, (e) => onError(String(e)));
  useEffect(() => {
    if (!active) return;
    load();
    api.caseMemory().then(([image]) => setMemory(image !== ""), (e) => onError(String(e)));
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

  const columns: Column<Sample>[] = [
    { id: "file", title: "File", cell: (s) => s.path.split("/").pop(), td: (s) => ({ title: s.path }) },
    { id: "from", title: "From", cell: (s) => s.origin, td: (s) => ({ title: s.origin }) },
    { id: "bytes", title: "Bytes", cell: (s) => s.size.toLocaleString() },
    { id: "sha256", title: "SHA-256", className: "sha", cell: (s) => s.sha256 },
    {
      id: "actions",
      title: "Actions",
      head: "",
      cell: (s) => (
        <>
          <button onClick={() => openFile(s.path)}>View</button>
          <button disabled={!!busy} onClick={() => api.sampleRemove(s.path).then(() => { setZip(undefined); load(); }, (e) => onError(String(e)))}>Remove</button>
        </>
      ),
    },
  ];

  return (
    <section className="page">
      <p className="note">
        Files to examine on a malware analysis machine. They are saved as one ZIP with the password <strong>infected</strong>.
        ArtifactHub does not run them. Antivirus on this computer may remove malicious ones.
      </p>
      <div className="row">
        {memory && (
          <button disabled={!!busy} title="Dumps the processes marked in the memory and disk comparison"
            onClick={() => work("Collecting…", async () => `${files(await api.samplesCollect())} added.`)}>
            Collect what stands out
          </button>
        )}
        <button className="primary" disabled={!!busy || !list?.length}
          onClick={() => work("Writing the ZIP…", async () => {
            const made = await api.samplesExport();
            setZip(made);
            return "";
          })}>
          Save ZIP{list && ` (${list.length})`}
        </button>
        <button onClick={() => api.samplesFolder().catch((e) => onError(String(e)))}>Open ZIP folder</button>
      </div>
      {memory && (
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
      )}
      {busy && <Busy label={busy} line={log[log.length - 1]} onCancel={() => api.cancel().catch((e) => onError(String(e)))} />}
      {note && <p className="note" role="status">{note}</p>}
      {zip && (
        <p className="note" role="status">
          {files(zip.files)} saved to {zip.path}
          {zip.missing.length > 0 && ` Not included, no longer readable: ${zip.missing.join(", ")}`}
        </p>
      )}
      {log.length > 0 && <pre className="log">{[...log].reverse().join("\n")}</pre>}
      {list && (list.length === 0 ? (
        <p className="note">
          Nothing yet. Right-click {memory ? "a file or a memory row in any table, or dump above" : "a file in any table"}.
        </p>
      ) : (
        <DataTable name="samples" className="samples" columns={columns} rows={list} rowKey={(s) => s.path} />
      ))}
    </section>
  );
}
