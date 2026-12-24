import { useEffect, useRef, useState, type ReactNode } from "react";
import { api, listen, pick, type Found, type MemoryPlugin } from "./api";
import { stopVt } from "./vt";
import { Busy } from "./Busy";
import { DataTable, type Column } from "./DataTable";
import "./case.css";

// Outside the component, so it runs when the log appears and not on every line.
const reveal = (log: HTMLElement | null) => log?.scrollIntoView({ block: "nearest" });

/** Two ways of writing one folder. */
export const sameFolder = (a: string, b: string) => {
  const plain = (path: string) => path.trim().replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
  return plain(a) === plain(b);
};

// The same words as engine::READY.
const READY = "Results are ready; file checks continue";

// Plugins of this group take secrets out of the image, so they are only ever ticked by hand.
const SECRETS = "Passwords";

/** A part of the screen opened by its heading. It opens by itself once `held` (it has input or is running). */
function Section({ title, hint, held, children }: { title: string; hint: string; held: boolean; children: ReactNode }) {
  const [open, setOpen] = useState(held);
  const [had, setHad] = useState(held);
  if (held !== had) {
    setHad(held);
    // Only ever opens: emptying a field must not fold the section away under the pointer.
    if (held) setOpen(true);
  }
  return (
    <div className="cs-section">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span aria-hidden="true">{open ? "▾" : "▸"}</span> {title}
        <span className="note">{hint}</span>
      </button>
      {open && <div className="cs-body">{children}</div>}
    </div>
  );
}

type Props = {
  /** What is typed in the case folder field; the open case can be another. */
  folder: string;
  setFolder: (s: string) => void;
  evidence: string;
  setEvidence: (s: string) => void;
  /** The folder of the open case, empty when none is. */
  openFolder: string;
  onError: (s: string) => void;
  /** What still runs after the results were shown; `done` once it has ended. */
  onBehind: (line: string, done?: boolean) => void;
  /** This folder's case is now the open one, whether or not anything was read into it yet. */
  onSwitched: (folder: string) => void;
  onOpened: (folder: string, next?: "Overview" | "Artifacts" | "Case") => void;
};

export function CaseScreen({ folder, setFolder, evidence, setEvidence, openFolder, onError, onSwitched, onOpened, onBehind }: Props) {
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
  const [capture, setCapture] = useState("");
  const [zeek, setZeek] = useState("");
  const [existing, setExisting] = useState(() => localStorage.getItem("caseFolder") ?? "");
  const [adding, setAdding] = useState(false);
  const [list, setList] = useState(false);
  const [all, setAll] = useState(false);

  const mine = useRef(false);
  const [held, setHeld] = useState(false);

  // The last case that opened is not offered again once it is gone.
  useEffect(() => {
    const last = localStorage.getItem("caseFolder");
    if (!last) return;
    api.caseExists(last).then((there) => {
      if (there) return;
      localStorage.removeItem("caseFolder");
      setExisting((typed) => (typed === last ? "" : typed));
    }, () => {});
  }, []);
  useEffect(() => {
    let current = true;
    setHeld(false);
    if (folder) api.caseExists(folder).then((there) => current && setHeld(there), () => {});
    return () => {
      current = false;
    };
  }, [folder, openFolder]);

  useEffect(() => {
    api.memoryPlugins().then((list) => {
      setPlugins(list);
      setWanted(new Set(list.filter((p) => p.quick).map((p) => p.id)));
    }, (e) => onError(String(e)));
  }, []);
  useEffect(() => { if (openFolder) setExisting(openFolder); }, [openFolder]);

  // A memory image, capture or Zeek folder belongs to the case folder it was opened with.
  const clearInputs = () => { setImage(""); setPagefile(""); setCapture(""); setZeek(""); setLog([]); setFailed([]); };
  const changeFolder = (next: string) => {
    // The evidence of the open case is not carried over to another folder.
    if (openFolder && sameFolder(folder, openFolder)) setEvidence("");
    clearInputs();
    setFolder(next);
  };

  useEffect(() => {
    // Other screens report progress on the same channel.
    const stop = listen<string>("progress", (e) => {
      if (!mine.current) return;
      setLog((l) => [...l.slice(-300), e.payload]);
      // Everything but the file checks is in: show it, and let those carry on behind.
      if (e.payload === READY) ready.current();
    });
    return () => void stop.then((f) => f());
  }, []);

  // The results of the running job were shown before it ended.
  const early = useRef(false);
  const ready = useRef(() => {});
  ready.current = () => {
    early.current = true;
    onOpened(folder);
  };
  const line = log[log.length - 1] ?? "";
  useEffect(() => {
    if (early.current && busy) onBehind(line === READY ? "Checking files…" : line);
  }, [line, busy]);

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
    // Stopped or failed after the results were shown.
    if (early.current) onBehind("", true);
    early.current = false;
    setBusy(false);
    setJob("");
    setAdding(false);
  };

  const cancel = () => {
    stopped.current = true;
    setJob("stopping");
    api.cancel().catch((e) => onError(String(e)));
  };

  // With something failed or skipped the screen stays here, beside the log.
  const done = (problems: string[], next?: "Artifacts") => {
    setFailed(problems);
    // Already on screen: whoever is reading it stays where they are.
    if (early.current) return onBehind("", true);
    onOpened(folder, problems.length ? "Case" : next);
  };

  const openCase = async (path: string, create = false) => {
    try {
      const known = await api.openCase(path, create);
      onSwitched(path);
      return known;
    } catch (e) {
      // A case that fails to open can leave none open: bring back the one that was.
      if (openFolder && !sameFolder(path, openFolder) && !/^(there is no case|a job is still running)/.test(String(e))) {
        await api.openCase(openFolder).catch(() => {});
      }
      throw e;
    }
  };

  // The last case that opened.
  const remembered = localStorage.getItem("caseFolder") ?? "";
  const isRemembered = (path: string) => !!path && !!remembered && sameFolder(path, remembered);

  const openExisting = (path: string) =>
    work(async () => {
      const known = await openCase(path).catch((e) => {
        // Gone since last time: not offered again.
        if (isRemembered(path) && String(e).startsWith("there is no case")) {
          localStorage.removeItem("caseFolder");
          setExisting("");
        }
        throw e;
      });
      const other = !sameFolder(path, folder);
      if (other) clearInputs();
      setFolder(path);
      if (known || other) setEvidence(known);
      const [memory, swap] = await api.caseMemory();
      setImage(memory);
      setPagefile(swap);
      const [network, fromZeek] = await api.casePcap();
      setCapture(fromZeek ? "" : network);
      setZeek(fromZeek ? network : "");
      onOpened(path);
    });

  const analyse = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      if (stopped.current) return;
      done(await api.memoryRun(image, pagefile, [...wanted], offline), "Artifacts");
    }, true);

  const analyseCapture = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      if (stopped.current) return;
      done(await api.pcapRun(capture), "Artifacts");
      // The case has one set of network tables, so the other source is no longer in it.
      setZeek("");
    }, true);

  const importZeek = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      if (stopped.current) return;
      done(await api.zeekRun(zeek), "Artifacts");
      setCapture("");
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

  // One box for a whole list: ticked when everything in it is, half-ticked when only some is.
  const chooseAll = (ids: string[], have: Set<string>, set: (s: Set<string>) => void, extra?: string) => {
    const count = ids.filter((id) => have.has(id)).length;
    return (
      <label className="check">
        <input
          type="checkbox"
          disabled={busy || !ids.length}
          checked={ids.length > 0 && count === ids.length}
          ref={(box) => { if (box) box.indeterminate = count > 0 && count < ids.length; }}
          onChange={(e) => set(e.target.checked ? new Set([...have, ...ids]) : new Set())}
        />
        Choose all{extra}
      </label>
    );
  };

  const scan = () =>
    work(async () => {
      await openCase(folder, true);
      if (stopped.current) return;
      const inventory = await api.scan(evidence);
      setFound(inventory);
      setChosen(new Set(inventory.filter((f) => f.count > 0 && !f.optional).map((f) => f.id)));
    }, true);

  const run = () =>
    work(async () => {
      setLog([]);
      done(await api.run(evidence, [...chosen]));
    }, true);

  const browse = async (directory: boolean) => {
    const path = await pick({ directory, defaultPath: evidence || undefined, filters: directory ? undefined : [{ name: "Image", extensions: ["ad1", "e01", "vhdx", "dd", "raw", "img", "001"] }] });
    if (typeof path === "string") setEvidence(path);
  };

  // Files outside the evidence: a saved web page or a note lying beside the triage folder.
  const addOutside = async (directory: boolean) => {
    const picked = await pick({ directory, multiple: true });
    if (!picked) return;
    const paths = Array.isArray(picked) ? picked : [picked];
    await work(async () => {
      setAdding(true);
      setLog([]);
      const known = await openCase(folder, true);
      if (known && !evidence) setEvidence(known);
      if (stopped.current) return;
      const added = await api.addFiles(paths);
      setFailed(added.problems);
      setLog((l) => [...l, `${added.files} files added: see the Files tab, under case:added/`]);
      onOpened(folder, "Case");
    }, true);
  };

  const tools: Column<Found>[] = [
    {
      id: "parse",
      title: "Parse",
      cell: (f) => (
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
      ),
    },
    { id: "tool", title: "Tool", cell: (f) => f.name },
    { id: "files", title: "Matching files", cell: (f) => f.count || "none in this evidence" },
  ];
  const local = found.filter((f) => !f.optional);
  const present = local.filter((f) => f.count > 0);
  const absent = local.length - present.length;
  const online = found.filter((f) => f.optional);
  const sending = online.filter((f) => chosen.has(f.id)).length;
  const secrets = plugins.some((p) => p.group === SECRETS);

  return (
    <section className="page">
      <div className="cs-box">
        <label>
          <strong>Open an existing case</strong>
          <div className="row">
            <input value={existing} disabled={busy} placeholder="Folder of a case made before" onChange={(e) => setExisting(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && existing && !busy && openExisting(existing)} />
            <button disabled={busy} onClick={() => pick({ directory: true, defaultPath: existing || folder || undefined }).then((p) => typeof p === "string" && setExisting(p))}>Browse…</button>
            <button className={isRemembered(existing) ? "primary" : undefined} disabled={busy || !existing} onClick={() => openExisting(existing)}>Open</button>
          </div>
        </label>
      </div>

      <h2 className="cs-title">New case, or more evidence for the open one</h2>
      <label>
        1. Case folder
        <div className="row">
          <input value={folder} disabled={busy} onChange={(e) => changeFolder(e.target.value)} />
          <button disabled={busy} onClick={() => pick({ directory: true, defaultPath: folder || undefined }).then((p) => typeof p === "string" && changeFolder(p))}>Browse…</button>
        </div>
        {held && !(openFolder && sameFolder(folder, openFolder)) && (
          <p className="note">This folder already holds a case: what you scan is added to it.</p>
        )}
      </label>
      <label>
        2. Evidence (AD1 image, E01, VHDX or raw disk image, or triage folder)
        <div className="row">
          <input value={evidence} disabled={busy} onChange={(e) => setEvidence(e.target.value)} />
          {/* Blue marks the next step: choosing the evidence, then Scan, then Run. */}
          <button className={evidence ? undefined : "primary"} disabled={busy} onClick={() => browse(false)}>Image…</button>
          <button className={evidence ? undefined : "primary"} disabled={busy} onClick={() => browse(true)}>Folder…</button>
          <button className={evidence && !found.length ? "primary" : undefined} disabled={busy || !folder || !evidence} onClick={scan}>Scan</button>
        </div>
      </label>

      {found.length > 0 && (
        <div className="cs-found">
          <div className="row cs-run">
            <strong>{present.length} {present.length === 1 ? "tool" : "tools"} found</strong>
            <button className="primary" disabled={busy || chosen.size === 0} onClick={run}>
              {busy ? "Working…" : "Run selected tools"}
            </button>
            <button aria-expanded={list} onClick={() => setList(!list)}>{list ? "Hide tool list" : "Choose tools"}</button>
            <span className="note">
              {chosen.size} selected
              {sending > 0 && `, ${sending} of them online: file hashes will be sent out`}
            </span>
          </div>
          {list && (
            <>
              {/* The online checks send hashes out, so they are only ever ticked one by one. */}
              {chooseAll(present.map((f) => f.id), chosen, setChosen,
                online.length ? " (online checks are ticked separately)" : "")}
              <DataTable name="case-tools" className="tools" columns={tools} rows={all ? local : present} rowKey={(f) => f.id}
                row={(f) => ({ className: f.count ? undefined : "muted" })} />
              {absent > 0 && (
                <button onClick={() => setAll(!all)}>
                  {all ? "Hide" : "Show all:"} {absent} with nothing in this evidence
                </button>
              )}
            </>
          )}
        </div>
      )}

      <div className="cs-extras">
        <Section title="Memory (RAM image)" hint="with or without the disk above" held={!!image}>
          <label>
            Memory image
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
              {chooseAll(plugins.filter((p) => p.id !== "info" && p.group !== SECRETS).map((p) => p.id), wanted, setWanted,
                secrets ? " plugins (password hashes, LSA secrets and cached domain logons are ticked separately)" : " plugins")}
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
        </Section>

        <Section title="Network capture or Zeek logs" hint="with or without the evidence above" held={!!(capture || zeek)}>
          <label>
            Network capture (PCAP)
            <div className="row">
              <input value={capture} disabled={busy} onChange={(e) => setCapture(e.target.value)} />
              <button disabled={busy} onClick={() => chooseFile(capture, setCapture, "Packet capture", ["pcap", "pcapng", "cap"])}>File…</button>
            </div>
          </label>
          {capture && (
            <button className="primary" disabled={busy || !folder} onClick={analyseCapture}>
              {busy ? "Working…" : "Analyse capture"}
            </button>
          )}
          <label>
            Zeek (Bro) logs, in place of a capture
            <div className="row">
              <input value={zeek} disabled={busy} onChange={(e) => setZeek(e.target.value)} />
              <button disabled={busy} onClick={() => pick({ directory: true, defaultPath: zeek || undefined }).then((p) => typeof p === "string" && setZeek(p))}>Zeek logs…</button>
            </div>
          </label>
          {zeek && (
            <button className="primary" disabled={busy || !folder} onClick={importZeek}>
              {busy ? "Working…" : "Import Zeek logs"}
            </button>
          )}
        </Section>

        <Section title="Added files" hint="files from outside the evidence" held={adding}>
          <div className="row">
            <button disabled={busy || !folder} onClick={() => addOutside(false).catch((e) => onError(String(e)))}>Add file…</button>
            <button disabled={busy || !folder} onClick={() => addOutside(true).catch((e) => onError(String(e)))}>Add folder…</button>
          </div>
          <p className="note">Such as a saved web page or a note. Copied into the case and listed in Files; never run.</p>
        </Section>

        {online.length > 0 && (
          <Section title="Online checks" hint="these send file hashes out; off unless ticked" held={sending > 0}>
            {online.map((f) => (
              <label key={f.id} className="check">
                <input
                  type="checkbox"
                  disabled={!f.count || busy}
                  checked={chosen.has(f.id)}
                  onChange={(e) => {
                    const next = new Set(chosen);
                    if (e.target.checked) next.add(f.id);
                    else next.delete(f.id);
                    setChosen(next);
                  }}
                />
                {f.name} ({f.count ? `${f.count.toLocaleString()} files` : "none in this evidence"})
              </label>
            ))}
            <p className="note">The ticked ones run with “Run selected tools”.</p>
          </Section>
        )}
      </div>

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
