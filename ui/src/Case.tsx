import { useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { active, api, listen, pick, type Found, type Job, type MemoryPlugin, type Plan } from "./api";
import { stopVt } from "./vt";
import { Computers } from "./context";
import type { Tab } from "./App";
import { Busy } from "./Busy";
import { PlanView } from "./Plan";
import { KeysButton } from "./Reputation";
import { useAppSettings } from "./appSettings";
import "./case.css";

// Outside the component, so it runs when the log appears and not on every line.
const reveal = (log: HTMLElement | null) => log?.scrollIntoView({ block: "nearest" });

/** Two ways of writing one folder. */
export const sameFolder = (a: string, b: string) => {
  const plain = (path: string) => path.trim().replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
  return plain(a) === plain(b);
};

const IMAGES = ["ad1", "e01", "vhdx", "dd", "raw", "img", "001"];

// Plugins of this group take secrets out of the image, so they are only ever ticked by hand.
const SECRETS = "Passwords";

// What each tool reads, said in words; its own name follows in small type.
const WHAT: Record<string, string> = {
  amcacheparser: "Programs seen (Amcache)",
  appcompatcacheparser: "Programs run (Shimcache)",
  content: "Text inside files, for search",
  databases: "Rows inside databases, for search",
  evtxecmd: "Windows event logs",
  hashes: "Signatures and known hashes",
  hidden: "Hidden and disguised files",
  jlecmd: "Jump lists (recent files)",
  lecmd: "Shortcut (LNK) files",
  mftecmd: "File table ($MFT)",
  mftecmd_usn: "File changes (USN journal)",
  ntds: "Domain accounts and hashes (NTDS.dit)",
  outlook: "Outlook mail",
  pecmd: "Prefetch (programs run)",
  rbcmd: "Recycle Bin",
  recentfilecacheparser: "Recent programs (Windows 7)",
  recmd: "Registry",
  recmd_unlogged: "Registry without its logs",
  resident: "Small and deleted files",
  sam: "Local accounts and secrets (SAM)",
  sbecmd: "Folders opened (ShellBags)",
  skype: "Skype chats",
  sqlecmd: "Browser and app databases",
  srumecmd: "Program and network use (SRUM)",
  sumecmd: "Server user access logs",
  webcache: "Internet Explorer and Edge history",
  wxtcmd: "Windows timeline (activities)",
};

const KINDS = [["disk", "Disk"], ["memory", "Memory (RAM)"], ["network", "Network"], ["files", "Other files"]] as const;

const lastName = (path: string) => path.replace(/[\\/]+$/, "").split(/[\\/]/).pop() ?? path;

/** A titled box of choices. */
function Group({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <div className="cs-group">
      <div className="cs-group-head">
        <strong>{title}</strong>
        {hint && <span className="note">{hint}</span>}
      </div>
      {children}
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
  /** The runs going on beside the screens. */
  jobs: Job[];
  /** A run was started by one of the single "run" buttons: show its results when they come. */
  onStarted: (id: number) => void;
  /** This folder's case is now the open one, whether or not anything was read into it yet. */
  onSwitched: (folder: string) => void;
  onOpened: (folder: string, next?: Tab) => void;
  /** A computer of the case to open, asked for elsewhere, and the tab to stay on. */
  wanted?: { id: number; folder: string; tab: Tab };
  onSettings: () => void;
};

export function CaseScreen({ folder, setFolder, evidence, setEvidence, openFolder, onError, onSwitched, onOpened, jobs, onStarted, wanted: asked, onSettings }: Props) {
  // Offline mode holds for the whole app; then nothing here sends anything.
  const allOffline = !!useAppSettings()?.offline;
  const computers = useContext(Computers);
  // The "Add computer" form, while it is filled in.
  const [newOne, setNewOne] = useState<{ name: string; evidence: string }>();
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
  const [all, setAll] = useState(false);
  // Without an open case: the two choices, or a new case being made.
  const [mode, setMode] = useState<"start" | "new">("start");
  // "Another case": the open one stays open behind until something else is.
  const [away, setAway] = useState(false);
  // Evidence as one folder, read together, or one thing at a time.
  const [how, setHow] = useState<"folder" | "single">("folder");
  const [kind, setKind] = useState<(typeof KINDS)[number][0]>("disk");
  // Every disk tool, and those ticked for a folder run, whose disks are not listed beforehand.
  const [tools, setTools] = useState<Found[]>([]);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  // What "Add evidence folder" found, until it is run or discarded.
  const [plan, setPlan] = useState<Plan>();
  // Runs of the case folder in the field: the same kind is not started twice.
  const going = jobs.filter((j) => active(j) && sameFolder(j.folder, folder));
  const reading = (kind: Job["kind"]) => going.some((j) => j.kind === kind);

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
  useEffect(() => {
    api.toolList().then((list) => {
      setTools(list);
      setPicked(new Set(list.filter((t) => !t.optional).map((t) => t.id)));
    }, (e) => onError(String(e)));
  }, []);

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
    });
    return () => void stop.then((f) => f());
  }, []);

  // A scan belongs to the folder and evidence it was made with.
  useEffect(() => setFound([]), [folder, evidence]);
  // And a plan to the case folder it was made for.
  useEffect(() => setPlan(undefined), [folder]);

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
    setAdding(false);
  };

  const cancel = () => {
    stopped.current = true;
    setJob("stopping");
    api.cancel().catch((e) => onError(String(e)));
  };

  const openCase = async (path: string, create = false) => {
    try {
      const known = await api.openCase(path, create);
      onSwitched(path);
      setAway(false);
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

  const openExisting = (path: string, next?: Tab) =>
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
      setFound([]);
      setPlan(undefined);
      setMode("start");
      setHow("single");
      setKind("disk");
      onOpened(path, next);
    });

  useEffect(() => {
    if (!asked) return;
    if (busy) return onError("a job is still running: wait for it to end, or cancel it");
    openExisting(asked.folder, asked.tab);
  }, [asked?.id]);

  // A new computer is opened like a case, and its evidence listed straight away.
  const addComputer = (form: { name: string; evidence: string }) =>
    work(async () => {
      const path = await api.addComputer(form.name, form.evidence);
      setNewOne(undefined);
      const known = await openCase(path);
      clearInputs();
      setFolder(path);
      setEvidence(known);
      onOpened(path, "Case");
      if (!known || stopped.current) return;
      const inventory = await api.scan(known);
      setHow("single");
      setKind("disk");
      setFound(inventory);
      setChosen(new Set(inventory.filter((f) => f.count > 0 && !f.optional).map((f) => f.id)));
    }, true);

  const analyse = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      if (stopped.current) return;
      onStarted(await api.memoryRun(image, pagefile, [...wanted], offline));
    });

  const analyseCapture = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      if (stopped.current) return;
      onStarted(await api.pcapRun(capture));
      // The case has one set of network tables, so the other source is no longer in it.
      setZeek("");
    });

  const importZeek = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      if (stopped.current) return;
      onStarted(await api.zeekRun(zeek));
      setCapture("");
    });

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
      // An online check the examiner ticked stays ticked when the evidence is scanned again.
      setChosen((before) => new Set(inventory.filter((f) => f.count > 0 && (!f.optional || before.has(f.id))).map((f) => f.id)));
    }, true);

  const run = () =>
    work(async () => {
      setLog([]);
      await openCase(folder, true);
      onStarted(await api.run(evidence, [...chosen]));
    });

  // The whole folder at once: first what it holds, then, on "Run", all of it side by side.
  const addFolder = async () => {
    const picked = await pick({ directory: true, defaultPath: plan?.folder || evidence || undefined });
    if (typeof picked !== "string") return;
    await work(async () => {
      setPlan(undefined);
      setLog([]);
      setPlan(await api.planFolder(picked, folder));
      setLog([]);
    });
  };
  const runPlan = () =>
    work(async () => {
      if (!plan) return;
      setLog([]);
      await openCase(folder, true);
      const started = await api.planRun(folder, plan, [...picked], [...wanted], offline);
      setPlan(undefined);
      setFailed(started.notes);
      // Read again: the case may have new computers.
      onOpened(folder, "Case");
    });
  const keepOffline = (value: boolean) => {
    setOffline(value);
    localStorage.setItem("memoryOffline", String(value));
  };

  const browseNew = async (directory: boolean) => {
    const path = await pick({ directory, defaultPath: newOne?.evidence || evidence || undefined, filters: directory ? undefined : [{ name: "Image", extensions: IMAGES }] });
    if (typeof path === "string") setNewOne((form) => form && { ...form, evidence: path });
  };

  const browse = async (directory: boolean) => {
    const path = await pick({ directory, defaultPath: evidence || undefined, filters: directory ? undefined : [{ name: "Image", extensions: IMAGES }] });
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
      setLog((l) => [...l, `${added.files} ${added.files === 1 ? "file" : "files"} added: see the Files tab, under case:added/`]);
      onOpened(folder, "Case");
    }, true);
  };

  const local = found.filter((f) => !f.optional);
  const present = local.filter((f) => f.count > 0);
  const absent = local.length - present.length;
  const online = found.filter((f) => f.optional);
  const sending = online.filter((f) => chosen.has(f.id)).length;
  const secrets = plugins.some((p) => p.group === SECRETS);

  const toggle = (have: Set<string>, id: string, on: boolean) => {
    const next = new Set(have);
    if (on) next.add(id);
    else next.delete(id);
    return next;
  };

  const toolChecks = (list: Found[], have: Set<string>, set: (s: Set<string>) => void, counted: boolean) => (
    <div className="cs-checks">
      {list.map((f) => (
        <label key={f.id} className="check">
          <input type="checkbox" disabled={busy || (counted && !f.count)} checked={have.has(f.id)}
            onChange={(e) => set(toggle(have, f.id, e.target.checked))} />
          <span>
            {WHAT[f.id] ?? f.name}
            <small>{[WHAT[f.id] && f.name, counted && `${f.count.toLocaleString()} ${f.count === 1 ? "file" : "files"}`].filter(Boolean).join(" · ")}</small>
          </span>
        </label>
      ))}
    </div>
  );

  const onlineChecks = (list: Found[], have: Set<string>, set: (s: Set<string>) => void, counted: boolean) => list.length > 0 && (
    <Group title="Online checks" hint={allOffline ? "offline mode is on (Settings): these will not run" : "these send file hashes out; off unless ticked"}>
      {toolChecks(list, have, set, counted)}
      <div><KeysButton /></div>
    </Group>
  );

  const memoryChoice = () => (
    <>
      {chooseAll(plugins.filter((p) => p.id !== "info" && p.group !== SECRETS).map((p) => p.id), wanted, setWanted,
        secrets ? " plugins (password hashes, LSA secrets and cached domain logons are ticked separately)" : " plugins")}
      {checklist(plugins.filter((p) => p.quick))}
      <details>
        <summary>More plugins ({plugins.filter((p) => !p.quick).length})</summary>
        {[...new Set(plugins.filter((p) => !p.quick).map((p) => p.group))].map((group) => (
          <div key={group}>
            <strong>{group}</strong>
            {checklist(plugins.filter((p) => !p.quick && p.group === group))}
          </div>
        ))}
      </details>
      <label className="check" title="Without this, Windows symbol files are fetched from Microsoft the first time. Only their name and ID are sent.">
        <input type="checkbox" checked={offline || allOffline} disabled={busy || allOffline} onChange={(e) => keepOffline(e.target.checked)} />
        Offline: do not download Windows symbols
      </label>
    </>
  );

  const usual = tools.filter((t) => !t.optional);
  const planned = (what: "disk" | "memory") => !!plan?.items.some((i) => i.include && i.kind === what);

  const fromFolder = () => (
    <>
      <div className="row cs-pick">
        <button className={plan ? undefined : "primary"} disabled={busy || !folder}
          onClick={() => addFolder().catch((e) => onError(String(e)))}>{plan ? "Choose another folder…" : "Choose evidence folder…"}</button>
        <span className="note">The disks, memory images and captures in it are found and read together.</span>
      </div>
      {plan && (
        <PlanView plan={plan} setPlan={setPlan} busy={busy} offline={offline} setOffline={keepOffline} onRun={runPlan}
          ready={!planned("disk") || picked.size > 0}>
          {planned("disk") && (
            <Group title="On each disk" hint={`${usual.filter((t) => picked.has(t.id)).length} of ${usual.length} ticked; one with nothing to read is skipped`}>
              {chooseAll(usual.map((t) => t.id), picked, setPicked)}
              {toolChecks(usual, picked, setPicked, false)}
            </Group>
          )}
          {planned("memory") && (
            <Group title="On each memory image">
              {chooseAll(plugins.filter((p) => p.id !== "info" && p.group !== SECRETS).map((p) => p.id), wanted, setWanted,
                secrets ? " plugins (password hashes and secrets are ticked separately)" : " plugins")}
              {checklist(plugins.filter((p) => p.quick))}
              <details>
                <summary>More plugins ({plugins.filter((p) => !p.quick).length})</summary>
                {checklist(plugins.filter((p) => !p.quick))}
              </details>
            </Group>
          )}
          {planned("disk") && onlineChecks(tools.filter((t) => t.optional), picked, setPicked, false)}
        </PlanView>
      )}
    </>
  );

  const disk = () => (
    <>
      <label>
        Disk image or triage folder (AD1, E01, VHDX, raw)
        <div className="row">
          <input value={evidence} disabled={busy} onChange={(e) => setEvidence(e.target.value)} />
          {/* Blue marks the next step: choosing the evidence, then Scan, then Run. */}
          <button className={evidence ? undefined : "primary"} disabled={busy} onClick={() => browse(false)}>Image…</button>
          <button className={evidence ? undefined : "primary"} disabled={busy} onClick={() => browse(true)}>Folder…</button>
          <button className={evidence && !found.length ? "primary" : undefined} disabled={busy || !folder || !evidence || going.length > 0}
            title={going.length ? "Waits until the runs of this computer have ended" : undefined} onClick={scan}>Scan</button>
        </div>
      </label>
      {found.length === 0 && <p className="note">Scan lists what the disk holds. Then tick the tools to run.</p>}
      {found.length > 0 && (
        <>
          <Group title="Tools" hint={`${chosen.size - sending} of ${present.length} ticked`}>
            {chooseAll(present.map((f) => f.id), chosen, setChosen)}
            {toolChecks(all ? local : present, chosen, setChosen, true)}
            {absent > 0 && (
              <button className="cs-link" onClick={() => setAll(!all)}>
                {all ? "Hide" : "Show"} the {absent} with nothing on this disk
              </button>
            )}
          </Group>
          {onlineChecks(online, chosen, setChosen, true)}
          <div className="row cs-run">
            <button className="primary" disabled={busy || chosen.size === 0 || reading("disk")} onClick={run}>
              {busy ? "Working…" : reading("disk") ? "Running…" : "Run selected tools"}
            </button>
            {sending > 0 && <span className="note">{sending} online: file hashes will be sent out</span>}
          </div>
        </>
      )}
    </>
  );

  const memoryPanel = () => (
    <>
      <label>
        Memory image
        <div className="row">
          <input value={image} disabled={busy} onChange={(e) => setImage(e.target.value)} />
          <button className={image ? undefined : "primary"} disabled={busy}
            onClick={() => chooseFile(image, setImage, "Memory image", ["mem", "raw", "vmem", "dmp", "lime", "bin"])}>Image…</button>
        </div>
      </label>
      <label>
        Pagefile (optional)
        <div className="row">
          <input value={pagefile} disabled={busy} onChange={(e) => setPagefile(e.target.value)} />
          <button disabled={busy} onClick={() => chooseFile(pagefile, setPagefile, "Pagefile", ["sys"])}>File…</button>
        </div>
      </label>
      <Group title="Plugins" hint={`${wanted.size} ticked`}>{memoryChoice()}</Group>
      <div className="row cs-run">
        <button className="primary" disabled={busy || !folder || !image || reading("memory")} onClick={analyse}>
          {busy ? "Working…" : reading("memory") ? "Running…" : "Analyse memory"}
        </button>
      </div>
    </>
  );

  const network = () => (
    <>
      <label>
        Network capture (PCAP)
        <div className="row">
          <input value={capture} disabled={busy} onChange={(e) => setCapture(e.target.value)} />
          <button disabled={busy} onClick={() => chooseFile(capture, setCapture, "Packet capture", ["pcap", "pcapng", "cap"])}>File…</button>
          <button className="primary" disabled={busy || !folder || !capture || reading("network")} onClick={analyseCapture}>
            {reading("network") ? "Running…" : "Analyse"}
          </button>
        </div>
      </label>
      <label>
        Zeek (Bro) logs, in place of a capture
        <div className="row">
          <input value={zeek} disabled={busy} onChange={(e) => setZeek(e.target.value)} />
          <button disabled={busy} onClick={() => pick({ directory: true, defaultPath: zeek || undefined }).then((p) => typeof p === "string" && setZeek(p))}>Folder…</button>
          <button className="primary" disabled={busy || !folder || !zeek || reading("network")} onClick={importZeek}>Import</button>
        </div>
      </label>
    </>
  );

  const otherFiles = () => (
    <>
      <p className="note">Such as a saved web page or a note. Copied into the case and listed in Files; never run.</p>
      <div className="row">
        <button disabled={busy || !folder || going.length > 0} onClick={() => addOutside(false).catch((e) => onError(String(e)))}>Add file…</button>
        <button disabled={busy || !folder || going.length > 0} onClick={() => addOutside(true).catch((e) => onError(String(e)))}>Add folder…</button>
      </div>
    </>
  );

  const intake = () => (
    <div className="cs-card">
      <div className="cs-switch" role="group" aria-label="How to add evidence">
        <button className={how === "folder" ? "selected" : undefined} aria-pressed={how === "folder"} onClick={() => setHow("folder")}>
          A whole folder
        </button>
        <button className={how === "single" ? "selected" : undefined} aria-pressed={how === "single"} onClick={() => setHow("single")}>
          One by one
        </button>
      </div>
      {how === "folder" ? fromFolder() : (
        <>
          <div className="cs-tabs" role="group" aria-label="What to add">
            {KINDS.map(([id, title]) => (
              <button key={id} className={kind === id ? "selected" : undefined} aria-pressed={kind === id}
                onClick={() => { setKind(id); setLog([]); setFailed([]); }}>{title}</button>
            ))}
          </div>
          {kind === "disk" ? disk() : kind === "memory" ? memoryPanel() : kind === "network" ? network() : otherFiles()}
        </>
      )}
    </div>
  );

  const view = openFolder && !away ? "case" : mode;
  const caseRoot = openFolder.replace(/[\\/]computers[\\/][^\\/]+$/i, "");

  const browseCase = () => pick({ directory: true, defaultPath: existing || folder || undefined })
    .then((p) => (typeof p === "string" ? openExisting(p, "Case") : undefined), (e) => onError(String(e)));
  const newCase = () => {
    setAway(true);
    setMode("new");
    setHow("folder");
    api.defaultCaseFolder().then(changeFolder, (e) => onError(String(e)));
  };

  return (
    <section className="page cs-page">
      {view === "start" && (
        <div className="cs-start">
          <button className="cs-choice" disabled={busy} onClick={browseCase}>
            <strong>Open a case</strong>
            <span>Choose the folder of a case made before</span>
          </button>
          <button className="cs-choice" disabled={busy} onClick={newCase}>
            <strong>New case</strong>
            <span>Add evidence: a disk, memory, a capture</span>
          </button>
          <div className="cs-recent">
            <div><button className="cs-link" onClick={onSettings}>Settings and API keys</button></div>
            {openFolder
              ? <button className="cs-link" disabled={busy} onClick={() => openExisting(openFolder, "Case")}>← Back to {lastName(caseRoot)}</button>
              : existing && (
                <button className="cs-link" disabled={busy} title={existing} onClick={() => openExisting(existing, "Case")}>
                  Open the last case: {lastName(existing.replace(/[\\/]computers[\\/][^\\/]+$/i, ""))}
                </button>
              )}
          </div>
        </div>
      )}

      {view === "new" && (
        <>
          <div className="cs-head">
            <button disabled={busy} onClick={() => setMode("start")}>← Back</button>
            <h2>New case</h2>
          </div>
          <label>
            Case folder
            <div className="row">
              <input value={folder} disabled={busy} onChange={(e) => changeFolder(e.target.value)} />
              <button disabled={busy} onClick={() => pick({ directory: true, defaultPath: folder || undefined }).then((p) => typeof p === "string" && changeFolder(p))}>Browse…</button>
            </div>
            {held && <p className="note">This folder already holds a case: what you read is added to it.</p>}
          </label>
          {intake()}
        </>
      )}

      {view === "case" && (
        <>
          <div className="cs-head">
            <h2 title={openFolder}>{lastName(caseRoot)}</h2>
            <span className="cs-spacer" />
            <button disabled={busy} onClick={() => { setAway(true); setMode("start"); }}>Another case</button>
          </div>
          <div className="row cs-computers">
            {computers.list.length > 1 && computers.list.map((c) => (
              <button key={c.folder} className={c.current ? "selected" : undefined} disabled={busy} title={c.error ?? c.folder}
                onClick={() => !c.current && openExisting(c.folder, "Case")}>{c.name}</button>
            ))}
            <button disabled={busy} aria-expanded={!!newOne} onClick={() => setNewOne(newOne ? undefined : { name: "", evidence: "" })}>
              + Add computer
            </button>
          </div>
          {newOne && (
            <form className="cs-card" onSubmit={(e) => { e.preventDefault(); if (!busy && (newOne.name.trim() || newOne.evidence)) addComputer(newOne); }}>
              <label>
                Its evidence (image or triage folder)
                <div className="row">
                  <input value={newOne.evidence} disabled={busy} onChange={(e) => setNewOne({ ...newOne, evidence: e.target.value })} />
                  <button type="button" disabled={busy} onClick={() => browseNew(false)}>Image…</button>
                  <button type="button" disabled={busy} onClick={() => browseNew(true)}>Folder…</button>
                </div>
              </label>
              <label>
                Name (optional)
                <input value={newOne.name} disabled={busy} maxLength={60} placeholder="Else taken from the evidence"
                  onChange={(e) => setNewOne({ ...newOne, name: e.target.value })} />
              </label>
              <button className="primary" disabled={busy || !(newOne.name.trim() || newOne.evidence)}>Add and scan</button>
            </form>
          )}
          <h3>Read evidence into this case</h3>
          {intake()}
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
