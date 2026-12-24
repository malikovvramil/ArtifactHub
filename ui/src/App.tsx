import { useCallback, useEffect, useRef, useState } from "react";
import { active, api, type Computer, type Filter, type Followed, type Kind } from "./api";
import { Jobs, useJobs } from "./Jobs";
import { CaseScreen, sameFolder } from "./Case";
import { ScriptView } from "./ScriptView";
import { ViewText, type Viewed } from "./context";
import { Around, Computers, DecodeValue, FollowStream, OpenFile, SearchEverywhere, Trace, type Then } from "./context";
import { Decoder } from "./Decoder";
import { Entity, type Target } from "./Entity";
import { Execution } from "./Execution";
import { FileView } from "./FileView";
import { Indicators } from "./Indicators";
import { Programs } from "./Programs";
import { Samples } from "./Samples";
import { Sigma } from "./Sigma";
import { Yara } from "./Yara";
import { StreamView } from "./StreamView";
import { forgetViews } from "./DataView";
import { resetVt } from "./vt";
import { resetTi } from "./ti";
import { Overview } from "./Overview";
import { forgetSearch, Search } from "./Search";
import { Tables } from "./Tables";
import { TimeControl } from "./TimeControl";
import { Timeline } from "./Timeline";
import { Settings } from "./Settings";
import { forgetPasswordCheck } from "./Passwords";
import "./nav.css";

// The header shows the groups; the row under it, the tabs of the open one.
const GROUPS = {
  Case: ["Case"],
  Investigate: ["Overview", "Execution", "Programs"],
  Find: ["Search", "Trace", "Indicators", "Sigma", "YARA"],
  Data: ["Timeline", "Artifacts", "Files"],
  Tools: ["Samples", "Tool runs", "Decode", "EZ tools"],
  Settings: ["Settings"],
} as const;
type Group = keyof typeof GROUPS;
export type Tab = (typeof GROUPS)[Group][number];
const groups = Object.entries(GROUPS) as [Group, readonly Tab[]][];
// These work before a case is open.
const ALWAYS: readonly Tab[] = ["Case", "Decode", "EZ tools", "Settings"];
const ABOUT: Record<string, string> = {
  "TimelineExplorer.exe": "Sort, filter and group CSV and Excel files, such as tool output.",
  "RegistryExplorer.exe": "Browse registry hives, deleted keys included.",
  "ShellBagsExplorer.exe": "See which folders a user opened, from ShellBags.",
  "MFTExplorer.exe": "Browse an NTFS $MFT as a folder tree.",
  "JumpListExplorer.exe": "Look inside Jump List files.",
  "EZViewer.exe": "Read documents, CSV and other files without their own programs.",
  "SDBExplorer.exe": "Look inside Windows compatibility (shim) databases.",
};
type Jump = { id: number; source: string; initial: Partial<Filter> };

/** A value taken from a row, written so that the search box reads none of it as syntax: in quotes,
 *  so that a "-nop" in a command line is looked for rather than left out. */
const literal = (value: string) => value.split('"').filter((part) => part.trim()).map((part) => `"${part}"`).join(" ");
/** What Back returns to: a tab, or a change within a page to undo. */
type Step = Tab | (() => void);

export function App() {
  const [tab, setTab] = useState<Tab>("Case");
  const [past, setPast] = useState<Step[]>([]);
  // Not the last case's folder: it may be gone, and Scan would make it again.
  const [folder, setFolder] = useState("");
  const [evidence, setEvidence] = useState("");
  // The folder of the open case. `folder` is only what is typed on the Case screen.
  const [openFolder, setOpenFolder] = useState("");
  // Counts openings and runs; a new number drops everything loaded before. 0: nothing to show.
  const [opened, setOpened] = useState(0);
  const openings = useRef(0);
  const jobs = useJobs();
  // Runs started by one of the single buttons, whose results are shown when they come.
  const byHand = useRef(new Set<number>());
  // How much of each run has been read into the screens.
  const seen = useRef(new Map<number, number>());
  // Runs brought something while results were being read: it waits for a click.
  const [newResults, setNewResults] = useState(false);
  useEffect(() => setNewResults(false), [opened]);
  const [visited, setVisited] = useState(new Set<Tab>(["Case"]));
  const [error, setError] = useState("");
  const [gui, setGui] = useState<string[]>();
  const [jumps, setJumps] = useState<Partial<Record<Tab, Jump>>>({});
  const [request, setRequest] = useState<{ id: number; text: string }>();
  const [target, setTarget] = useState<Target>();
  const [computers, setComputers] = useState<Computer[]>([]);
  // A computer to open, asked for from the header or from a row or hit of another computer.
  const [wanted, setWanted] = useState<{ id: number; folder: string; tab: Tab }>();
  // What to show of it once it is open.
  const after = useRef<Then & { folder: string }>(undefined);
  const [viewing, setViewing] = useState<string>();
  const closeViewer = useCallback(() => setViewing(undefined), []);
  const [following, setFollowing] = useState<Followed>();
  const closeStream = useCallback(() => setFollowing(undefined), []);
  const [decoding, setDecoding] = useState<{ id: number; text: string }>();
  const [viewed, setViewed] = useState<{ id: number; what: Viewed }>();
  const viewText = useCallback((what: Viewed) => setViewed({ id: Date.now(), what }), []);
  const closeViewed = useCallback(() => setViewed(undefined), []);
  // The group follows the tab, however the tab was reached.
  const [group, tabs] = groups.find(([, list]) => list.includes(tab))!;
  const lastIn = useRef<Partial<Record<Group, Tab>>>({});
  lastIn.current[group] = tab;
  const usable = (t: Tab) => opened > 0 || ALWAYS.includes(t);

  const show = (next: Tab) => {
    if (next === tab) return;
    setPast((p) => [...p.slice(-30), tab]);
    setVisited((v) => new Set(v).add(next));
    setError("");
    setTab(next);
  };
  const showGroup = (name: Group, list: readonly Tab[]) => {
    const last = lastIn.current[name];
    const next = last && usable(last) ? last : list.find(usable);
    if (next) show(next);
  };
  const back = () => {
    const previous = past[past.length - 1];
    if (!previous) return;
    setPast(past.slice(0, -1));
    setError("");
    if (typeof previous === "function") previous();
    else setTab(previous);
  };
  // A page adds how to undo its last change; without one, all of those are dropped.
  const step = (undo?: () => void) =>
    setPast((p) => (undo ? [...p.slice(-30), undo] : p.filter((s) => typeof s !== "function")));
  const open = (source: string, initial: Partial<Filter>) => {
    const target: Tab = source === "events" ? "Timeline" : source === "files" ? "Files" : "Artifacts";
    setJumps((j) => ({ ...j, [target]: { id: Date.now(), source, initial: { ...initial } } }));
    show(target);
  };
  const everywhere = (text: string) => {
    setRequest({ id: Date.now(), text: literal(text) });
    show("Search");
  };
  const trace = (kind: Kind, value: string) => {
    setTarget({ id: Date.now(), kind, value });
    show("Trace");
  };
  const decode = (text: string) => {
    setDecoding({ id: Date.now(), text });
    setViewing(undefined); // The file viewer would cover the decoder.
    setViewed(undefined);
    show("Decode");
  };
  const around = (utc: string, seconds: number) => {
    const at = Date.parse(utc.slice(0, 19).replace(" ", "T") + "Z");
    if (Number.isNaN(at)) return;
    const stamp = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace("T", " ");
    // Whatever covers the screen would hide the timeline.
    setViewing(undefined);
    setViewed(undefined);
    setFollowing(undefined);
    open("events", { from: stamp(at - seconds * 1000), to: stamp(at + seconds * 1000) });
  };
  const tabNow = useRef<Tab>(tab);
  tabNow.current = tab;
  const openComputer = useCallback((folder: string, then?: Then) => {
    after.current = then && { ...then, folder };
    setViewing(undefined);
    setViewed(undefined);
    setFollowing(undefined);
    setWanted({ id: Date.now(), folder, tab: tabNow.current });
  }, []);
  // Another case is now open behind the screens: what was loaded from the last one goes.
  const switched = (path: string) => {
    if (openFolder && sameFolder(path, openFolder)) return;
    forgetViews();
    resetVt();
    resetTi();
    forgetPasswordCheck();
    if (!computers.some((c) => sameFolder(c.folder, path))) forgetSearch();
    // Another computer of the same case keeps the list, until it is read again.
    setComputers((list) => (list.some((c) => sameFolder(c.folder, path))
      ? list.map((c) => ({ ...c, current: sameFolder(c.folder, path) })) : []));
    setOpenFolder(path);
    setOpened(0);
    setJumps({});
    setRequest(undefined);
    setTarget(undefined);
    setPast([]);
    setVisited(new Set<Tab>(["Case"]));
    setTab((t) => (ALWAYS.includes(t) ? t : "Case"));
  };
  // Reads the case again where one stands: filters and the tab stay.
  const reload = () => setOpened(++openings.current);
  const loaded = (path: string, next: Tab = "Overview") => {
    const asked = after.current;
    after.current = undefined;
    const then = asked && sameFolder(asked.folder, path) ? asked : undefined;
    if (then) next = then.source === "events" ? "Timeline" : then.source === "files" ? "Files" : "Artifacts";
    forgetViews();
    localStorage.setItem("caseFolder", path);
    setOpenFolder(path);
    setOpened(++openings.current);
    setJumps(then ? { [next]: { id: Date.now(), source: then.source, initial: { ...then.initial } } } : {});
    setRequest(undefined);
    setTarget(undefined);
    setPast([]);
    setVisited(new Set<Tab>(["Case", next]));
    setTab(next);
  };

  // A run of this case has something new: read it again, where one stands.
  useEffect(() => {
    if (!openFolder) return;
    let fresh = false;
    let elsewhere = false;
    for (const job of jobs) {
      if (job.loaded <= (seen.current.get(job.id) ?? 0)) continue;
      seen.current.set(job.id, job.loaded);
      // Another computer's results leave the screens as they are; only its name may be new.
      if (!sameFolder(job.folder, openFolder)) {
        elsewhere = true;
        continue;
      }
      fresh = true;
      if (!byHand.current.has(job.id)) continue;
      byHand.current.delete(job.id);
      // With something failed or skipped the screen stays on the Case tab, where the run is listed.
      const good = (job.state === "done" || active(job)) && !job.problems.length;
      if (good && tabNow.current === "Case") show(job.kind === "disk" ? "Overview" : "Artifacts");
    }
    if (fresh) {
      localStorage.setItem("caseFolder", openFolder);
      // Reading again drops filters and places in the lists, so not from under the reader.
      if (opened === 0 || tab === "Case") reload();
      else setNewResults(true);
    } else if (elsewhere) {
      api.computers().then(setComputers, (e) => setError(String(e)));
    }
  }, [jobs, openFolder]);

  // Read again after an opening or a run: parsing can give a computer its name.
  useEffect(() => {
    if (!openFolder) return;
    let current = true;
    api.computers().then((list) => current && setComputers(list), (e) => current && setError(String(e)));
    return () => {
      current = false;
    };
  }, [openFolder, opened]);
  useEffect(() => {
    api.defaultCaseFolder().then((path) => setFolder((typed) => typed || path));
  }, []);
  useEffect(() => {
    if (tab === "EZ tools" && !gui?.length) api.guiTools().then(setGui, (e) => { setGui([]); setError(String(e)); });
  }, [tab]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.altKey && e.key === "ArrowLeft") {
        e.preventDefault();
        back();
      }
    };
    const mouse = (e: MouseEvent) => e.button === 3 && back();
    window.addEventListener("keydown", key);
    window.addEventListener("mouseup", mouse);
    return () => {
      window.removeEventListener("keydown", key);
      window.removeEventListener("mouseup", mouse);
    };
  }, [past]);

  const pane = (name: Tab, key: string, content: React.ReactNode) =>
    opened > 0 && visited.has(name) && (
      <div key={`${name}-${opened}-${key}`} className={tab === name ? "pane" : "pane off"}>{content}</div>
    );
  const table = jumps.Artifacts;

  const lastName = (path: string) => path.split(/[\\/]/).filter(Boolean).pop();
  const several = computers.length > 1;

  return (
    <Computers.Provider value={{ list: computers, open: openComputer }}>
    <SearchEverywhere.Provider value={everywhere}>
    <Trace.Provider value={trace}>
    <OpenFile.Provider value={setViewing}>
    <DecodeValue.Provider value={decode}>
    <Around.Provider value={around}>
    <ViewText.Provider value={viewText}>
    <FollowStream.Provider value={setFollowing}>
      <header>
        <strong>ArtifactHub</strong>
        <button disabled={past.length === 0} title="Alt+Left" onClick={back}>← Back</button>
        <nav>
          {groups.map(([name, list]) => (
            <button key={name} className={name === group ? "selected" : undefined}
              disabled={!list.some(usable)} onClick={() => showGroup(name, list)}>
              {name}
            </button>
          ))}
        </nav>
        <span className="right">
          <TimeControl />
          {newResults && <button className="primary" title="A run brought more results: read the case again to see them" onClick={reload}>Show new results</button>}
          {openFolder && !several && <span className="case" title={openFolder}>{lastName(openFolder)}</span>}
          {several && (
            <>
              <span className="case" title={computers[0].folder}>{lastName(computers[0].folder)}</span>
              <select aria-label="Computer" title="The computer of this case the screens show"
                value={computers.find((c) => c.current)?.folder ?? ""} onChange={(e) => openComputer(e.target.value)}>
                {computers.map((c) => <option key={c.folder} value={c.folder}>{c.name}</option>)}
              </select>
            </>
          )}
        </span>
      </header>
      {tabs.length > 1 && (
        <nav className="subnav" aria-label={group}>
          {tabs.map((t) => (
            <button key={t} className={t === tab ? "selected" : undefined} disabled={!usable(t)} onClick={() => show(t)}>
              {t}
            </button>
          ))}
        </nav>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      {/* Views stay mounted once visited, so filters, pages and scroll positions survive. */}
      <div className="stack">
        <div className={tab === "Case" ? "pane" : "pane off"}>
          <CaseScreen
            folder={folder} setFolder={setFolder} openFolder={openFolder}
            evidence={evidence} setEvidence={setEvidence}
            onError={setError} onSwitched={switched} onOpened={loaded}
            jobs={jobs} onStarted={(id) => byHand.current.add(id)} wanted={wanted} onSettings={() => show("Settings")}
          />
        </div>
        <div className={tab === "Settings" ? "pane" : "pane off"}>
          <Settings onError={setError} />
        </div>
        {pane("Overview", "", <Overview onOpen={open} onExecution={() => show("Execution")} onError={setError} />)}
        {pane("Execution", "", <Execution onOpen={open} onStep={step} onError={setError} />)}
        {pane("Programs", "", <Programs onError={setError} />)}
        {pane("Trace", "", <Entity target={target} onOpen={open} onError={setError} />)}
        {pane("Search", "", <Search active={tab === "Search"} request={request} onOpen={open} onError={setError} />)}
        {pane("Indicators", "", <Indicators active={tab === "Indicators"} onOpen={open} onError={setError} />)}
        {pane("Sigma", "", <Sigma onError={setError} />)}
        {pane("YARA", "", <Yara onError={setError} />)}
        {pane("Timeline", `${jumps.Timeline?.id}`, <Timeline initial={jumps.Timeline?.initial} onError={setError} />)}
        {pane("Artifacts", `${table?.id}`, <Tables open={table?.source} initial={table?.initial} onError={setError} />)}
        {pane("Files", `${jumps.Files?.id}`, <Tables fixed="files" initial={jumps.Files?.initial} onError={setError} />)}
        {pane("Samples", "", <Samples active={tab === "Samples"} onError={setError} />)}
        {pane("Tool runs", "", <Tables fixed="jobs" onError={setError} />)}
        <div className={tab === "Decode" ? "pane" : "pane off"}>
          <Decoder active={tab === "Decode"} canSearch={opened > 0} request={decoding} />
        </div>
        <div className={tab === "EZ tools" ? "pane" : "pane off"}>
          <section className="page">
            {!gui && <p role="status">Looking for the tools…</p>}
            {gui?.length === 0 && (
              <p>
                No EZ tools window program was found. Put Eric Zimmerman's tools in the <code>tools</code> folder of
                ArtifactHub (or install them with Chocolatey), then open this tab again.
              </p>
            )}
            {gui?.map((name) => (
              <div key={name} className="row" style={{ alignItems: "center" }}>
                <button onClick={() => api.openTool(name).catch((e) => setError(String(e)))}>
                  Open {name.replace(".exe", "")}
                </button>
                <span className="note">{ABOUT[name]}</span>
              </div>
            ))}
          </section>
        </div>
      </div>
      <Jobs jobs={jobs} onError={setError} />
      {viewing && <FileView key={viewing} path={viewing} onClose={closeViewer} />}
      {following && <StreamView what={following} onClose={closeStream} />}
    </FollowStream.Provider>
      {viewed && <ScriptView key={viewed.id} what={viewed.what} onClose={closeViewed} />}
    </ViewText.Provider>
    </Around.Provider>
    </DecodeValue.Provider>
    </OpenFile.Provider>
    </Trace.Provider>
    </SearchEverywhere.Provider>
    </Computers.Provider>
  );
}
