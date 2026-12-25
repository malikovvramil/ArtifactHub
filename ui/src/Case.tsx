import { useEffect, useState } from "react";
import { active, api, type Found, type Job, type Plan } from "./api";
import type { Tab } from "./App";
import { Busy } from "./Busy";
import { rebuildTimeline } from "./CaseDetails";
import { useAppSettings } from "./appSettings";
import { sameFolder, type CaseRun, type InputKind } from "./case/common";
import { FromFolder } from "./case/FromFolder";
import { useCaseFolders, useMemoryChoice, useToolChoice, useWork } from "./case/hooks";
import { DiskInput, MemoryInput, NetworkInput, OtherFilesInput } from "./case/Inputs";
import { Intake, NewCase, OpenCase, StartScreen, type NewComputer } from "./case/Screens";
import "./case.css";

export { sameFolder };

// Outside the component, so it runs when the log appears and not on every line.
const reveal = (log: HTMLElement | null) => log?.scrollIntoView({ block: "nearest" });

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
  const [newOne, setNewOne] = useState<NewComputer>();
  // What the disk scan listed, and what is ticked of it.
  const [found, setFound] = useState<Found[]>([]);
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [all, setAll] = useState(false);
  const [image, setImage] = useState("");
  const [pagefile, setPagefile] = useState("");
  const [capture, setCapture] = useState("");
  const [zeek, setZeek] = useState("");
  // Without an open case: the two choices, or a new case being made.
  const [mode, setMode] = useState<"start" | "new">("start");
  // "Another case": the open one stays open behind until something else is.
  const [away, setAway] = useState(false);
  const [how, setHow] = useState<"folder" | "single">("folder");
  const [kind, setKind] = useState<InputKind>("disk");
  // What "Add evidence folder" found, until it is run or discarded.
  const [plan, setPlan] = useState<Plan>();
  // Runs of the case folder in the field: the same kind is not started twice.
  const going = jobs.filter((j) => active(j) && sameFolder(j.folder, folder));
  const reading = (kind: Job["kind"]) => going.some((j) => j.kind === kind);

  // The hooks below hold effects, which run in the order written here.
  const { existing, setExisting, held } = useCaseFolders(folder, openFolder);
  const memory = useMemoryChoice(onError);
  useEffect(() => { if (openFolder) setExisting(openFolder); }, [openFolder]);
  const toolChoice = useToolChoice(onError);
  const { log, setLog, busy, job, failed, setFailed, stopped, work, cancel } = useWork(onError);

  // A memory image, capture or Zeek folder belongs to the case folder it was opened with.
  const clearInputs = () => { setImage(""); setPagefile(""); setCapture(""); setZeek(""); setLog([]); setFailed([]); };
  const changeFolder = (next: string) => {
    // The evidence of the open case is not carried over to another folder.
    if (openFolder && sameFolder(folder, openFolder)) setEvidence("");
    clearInputs();
    setFolder(next);
  };

  // A scan belongs to the folder and evidence it was made with.
  useEffect(() => setFound([]), [folder, evidence]);
  // And a plan to the case folder it was made for.
  useEffect(() => setPlan(undefined), [folder]);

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
  const addComputer = (form: NewComputer) =>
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

  const run: CaseRun = { folder, busy, work, stopped, openCase, setLog, setFailed, onError };
  const intake = (
    <Intake how={how} setHow={setHow} kind={kind} onKind={(id) => { setKind(id); setLog([]); setFailed([]); }}
      wholeFolder={
        <FromFolder run={run} plan={plan} setPlan={setPlan} evidence={evidence} memory={memory} toolChoice={toolChoice}
          allOffline={allOffline} onOpened={onOpened} />
      }
      single={{
        disk: <DiskInput run={run} evidence={evidence} setEvidence={setEvidence} found={found} setFound={setFound}
          chosen={chosen} setChosen={setChosen} all={all} setAll={setAll} waiting={going.length > 0} reading={reading("disk")}
          allOffline={allOffline} onStarted={onStarted} />,
        memory: <MemoryInput run={run} image={image} setImage={setImage} pagefile={pagefile} setPagefile={setPagefile}
          memory={memory} allOffline={allOffline} reading={reading("memory")} onStarted={onStarted} />,
        network: <NetworkInput run={run} capture={capture} setCapture={setCapture} zeek={zeek} setZeek={setZeek}
          reading={reading("network")} onStarted={onStarted} />,
        files: <OtherFilesInput run={run} evidence={evidence} setEvidence={setEvidence} waiting={going.length > 0}
          onOpened={onOpened} />,
      }} />
  );

  const view = openFolder && !away ? "case" : mode;
  const caseRoot = openFolder.replace(/[\\/]computers[\\/][^\\/]+$/i, "");

  const newCase = () => {
    setAway(true);
    setMode("new");
    setHow("folder");
    api.defaultCaseFolder().then(changeFolder, (e) => onError(String(e)));
  };

  return (
    <section className="page cs-page">
      {view === "start" && (
        <StartScreen busy={busy} folder={folder} openFolder={openFolder} caseRoot={caseRoot} existing={existing}
          openExisting={openExisting} onNew={newCase} onSettings={onSettings} onError={onError} />
      )}

      {view === "new" && (
        <NewCase busy={busy} folder={folder} changeFolder={changeFolder} held={held} onBack={() => setMode("start")}>
          {intake}
        </NewCase>
      )}

      {view === "case" && (
        <OpenCase busy={busy} openFolder={openFolder} caseRoot={caseRoot} evidence={evidence} newOne={newOne} setNewOne={setNewOne}
          addComputer={addComputer} openExisting={openExisting} onAnother={() => { setAway(true); setMode("start"); }}
          running={jobs.filter(active).length} onError={onError}
          onRebuild={() => work(async () => { setLog([]); await rebuildTimeline(); onOpened(openFolder, "Case"); })}>
          {intake}
        </OpenCase>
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
