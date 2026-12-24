import { useCallback, useEffect, useRef, useState } from "react";
import { api, type Filter, type Followed, type Kind } from "./api";
import { CaseScreen, sameFolder } from "./Case";
import { ScriptView } from "./ScriptView";
import { ViewText, type Viewed } from "./context";
import { Around, DecodeValue, FollowStream, OpenFile, SearchEverywhere, Trace } from "./context";
import { Decoder } from "./Decoder";
import { Entity, type Target } from "./Entity";
import { Execution } from "./Execution";
import { FileView } from "./FileView";
import { Indicators } from "./Indicators";
import { Programs } from "./Programs";
import { Samples } from "./Samples";
import { StreamView } from "./StreamView";
import { forgetViews } from "./DataView";
import { resetVt } from "./vt";
import { Overview } from "./Overview";
import { Search } from "./Search";
import { Tables } from "./Tables";
import { TimeControl } from "./TimeControl";
import { Timeline } from "./Timeline";
import "./nav.css";

// The header shows the groups; the row under it, the tabs of the open one.
const GROUPS = {
  Case: ["Case"],
  Investigate: ["Overview", "Execution", "Programs"],
  Find: ["Search", "Trace", "Indicators"],
  Data: ["Timeline", "Artifacts", "Files"],
  Tools: ["Samples", "Tool runs", "Decode", "EZ tools"],
} as const;
type Group = keyof typeof GROUPS;
type Tab = (typeof GROUPS)[Group][number];
const groups = Object.entries(GROUPS) as [Group, readonly Tab[]][];
// These work before a case is open.
const ALWAYS: readonly Tab[] = ["Case", "Decode", "EZ tools"];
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
  // A job that still runs after its results were shown: what it says, then that it has ended.
  const [behind, setBehind] = useState<{ line: string; done?: boolean }>();
  const [visited, setVisited] = useState(new Set<Tab>(["Case"]));
  const [error, setError] = useState("");
  const [gui, setGui] = useState<string[]>();
  const [jumps, setJumps] = useState<Partial<Record<Tab, Jump>>>({});
  const [request, setRequest] = useState<{ id: number; text: string }>();
  const [target, setTarget] = useState<Target>();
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
  // Another case is now open behind the screens: what was loaded from the last one goes.
  const switched = (path: string) => {
    if (openFolder && sameFolder(path, openFolder)) return;
    forgetViews();
    resetVt();
    setBehind(undefined);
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
  const reload = () => {
    setBehind(undefined);
    setOpened(++openings.current);
  };
  const loaded = (path: string, next: Tab = "Overview") => {
    forgetViews();
    setBehind(undefined);
    localStorage.setItem("caseFolder", path);
    setOpenFolder(path);
    setOpened(++openings.current);
    setJumps({});
    setRequest(undefined);
    setTarget(undefined);
    setPast([]);
    setVisited(new Set<Tab>(["Case", next]));
    setTab(next);
  };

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

  return (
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
          {behind && (behind.done
            ? <button className="primary" title="File checks have ended: read the case again to see them" onClick={reload}>Show file check results</button>
            : <span className="note behind" title="Runs in the background; Cancel is on the Case screen">{behind.line}</span>)}
          <TimeControl />
          {openFolder && <span className="case" title={openFolder}>{openFolder.split(/[\\/]/).filter(Boolean).pop()}</span>}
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
            onBehind={(line, done) => setBehind({ line, done })}
          />
        </div>
        {pane("Overview", "", <Overview onOpen={open} onExecution={() => show("Execution")} onError={setError} />)}
        {pane("Execution", "", <Execution onOpen={open} onStep={step} onError={setError} />)}
        {pane("Programs", "", <Programs onError={setError} />)}
        {pane("Trace", "", <Entity target={target} onOpen={open} onError={setError} />)}
        {pane("Search", "", <Search active={tab === "Search"} request={request} onOpen={open} onError={setError} />)}
        {pane("Indicators", "", <Indicators active={tab === "Indicators"} onOpen={open} onError={setError} />)}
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
  );
}
