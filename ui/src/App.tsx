import { useCallback, useEffect, useState } from "react";
import { api, type Filter, type Kind } from "./api";
import { CaseScreen } from "./Case";
import { DecodeValue, OpenFile, SearchEverywhere, Trace } from "./context";
import { Decoder } from "./Decoder";
import { Entity, type Target } from "./Entity";
import { FileView } from "./FileView";
import { Programs } from "./Programs";
import { Samples } from "./Samples";
import { forgetViews } from "./DataView";
import { resetVt } from "./vt";
import { Overview } from "./Overview";
import { Search } from "./Search";
import { Tables } from "./Tables";
import { TimeControl } from "./TimeControl";
import { Timeline } from "./Timeline";

const TABS = ["Case", "Overview", "Programs", "Trace", "Search", "Timeline", "Artifacts", "Files", "Samples", "Tool runs", "Decode", "EZ tools"] as const;
// These work before a case is open.
const ALWAYS: readonly Tab[] = ["Case", "Decode", "EZ tools"];
type Tab = (typeof TABS)[number];
type Jump = { id: number; source: string; initial: Partial<Filter> };

export function App() {
  const [tab, setTab] = useState<Tab>("Case");
  const [past, setPast] = useState<Tab[]>([]);
  const [folder, setFolder] = useState(() => localStorage.getItem("caseFolder") ?? "");
  const [evidence, setEvidence] = useState("");
  // Counts openings and runs; a new number drops everything loaded before. 0: nothing open.
  const [opened, setOpened] = useState(0);
  const [visited, setVisited] = useState(new Set<Tab>(["Case"]));
  const [error, setError] = useState("");
  const [gui, setGui] = useState<string[]>([]);
  const [jumps, setJumps] = useState<Partial<Record<Tab, Jump>>>({});
  const [request, setRequest] = useState<{ id: number; text: string }>();
  const [target, setTarget] = useState<Target>();
  const [viewing, setViewing] = useState<string>();
  const closeViewer = useCallback(() => setViewing(undefined), []);
  const [decoding, setDecoding] = useState<{ id: number; text: string }>();

  const show = (next: Tab) => {
    if (next === tab) return;
    setPast((p) => [...p.slice(-30), tab]);
    setVisited((v) => new Set(v).add(next));
    setError("");
    setTab(next);
  };
  const back = () => {
    const previous = past[past.length - 1];
    if (!previous) return;
    setPast(past.slice(0, -1));
    setError("");
    setTab(previous);
  };
  const open = (source: string, initial: Partial<Filter>) => {
    const target: Tab = source === "events" ? "Timeline" : source === "files" ? "Files" : "Artifacts";
    setJumps((j) => ({ ...j, [target]: { id: Date.now(), source, initial: { ...initial } } }));
    show(target);
  };
  const everywhere = (text: string) => {
    setRequest({ id: Date.now(), text });
    show("Search");
  };
  const trace = (kind: Kind, value: string) => {
    setTarget({ id: Date.now(), kind, value });
    show("Trace");
  };
  const decode = (text: string) => {
    setDecoding({ id: Date.now(), text });
    setViewing(undefined); // The file viewer would cover the decoder.
    show("Decode");
  };
  const loaded = (next: Tab = "Overview") => {
    forgetViews();
    localStorage.setItem("caseFolder", folder);
    setOpened((n) => n + 1);
    setJumps({});
    setRequest(undefined);
    setTarget(undefined);
    setPast([]);
    setVisited(new Set<Tab>(["Case", next]));
    setTab(next);
  };

  useEffect(() => {
    if (!folder) api.defaultCaseFolder().then(setFolder);
  }, []);
  useEffect(() => {
    if (tab === "EZ tools" && gui.length === 0) api.guiTools().then(setGui, (e) => setError(String(e)));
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
      <header>
        <strong>ArtifactHub</strong>
        <button disabled={past.length === 0} title="Alt+Left" onClick={back}>← Back</button>
        <nav>
          {TABS.map((t) => (
            <button key={t} className={t === tab ? "selected" : undefined}
              disabled={!opened && !ALWAYS.includes(t)} onClick={() => show(t)}>
              {t}
            </button>
          ))}
        </nav>
        <span className="right">
          <TimeControl />
          {opened > 0 && <span className="case" title={folder}>{folder.split(/[\\/]/).filter(Boolean).pop()}</span>}
        </span>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      {/* Views stay mounted once visited, so filters, pages and scroll positions survive. */}
      <div className="stack">
        <div className={tab === "Case" ? "pane" : "pane off"}>
          <CaseScreen
            folder={folder} setFolder={(f) => { if (opened) setEvidence(""); resetVt(); setFolder(f); setOpened(0); setPast([]); }}
            evidence={evidence} setEvidence={setEvidence}
            onError={setError} onOpened={loaded}
          />
        </div>
        {pane("Overview", "", <Overview onOpen={open} onError={setError} />)}
        {pane("Programs", "", <Programs onError={setError} />)}
        {pane("Trace", "", <Entity target={target} onOpen={open} onError={setError} />)}
        {pane("Search", "", <Search active={tab === "Search"} request={request} onOpen={open} onError={setError} />)}
        {pane("Timeline", `${jumps.Timeline?.id}`, <Timeline initial={jumps.Timeline?.initial} onError={setError} />)}
        {pane("Artifacts", `${table?.id}`, <Tables open={table?.source} initial={table?.initial} onError={setError} />)}
        {pane("Files", `${jumps.Files?.id}`, <Tables fixed="files" initial={jumps.Files?.initial} onError={setError} />)}
        {pane("Samples", "", <Samples active={tab === "Samples"} onError={setError} />)}
        {pane("Tool runs", "", <Tables fixed="jobs" onError={setError} />)}
        <div className={tab === "Decode" ? "pane" : "pane off"}>
          <Decoder active={tab === "Decode"} request={decoding} />
        </div>
        <div className={tab === "EZ tools" ? "pane" : "pane off"}>
          <section className="page">
            {gui.map((name) => (
              <button key={name} onClick={() => api.openTool(name).catch((e) => setError(String(e)))}>
                Open {name.replace(".exe", "")}
              </button>
            ))}
          </section>
        </div>
      </div>
      {viewing && <FileView key={viewing} path={viewing} onClose={closeViewer} />}
    </DecodeValue.Provider>
    </OpenFile.Provider>
    </Trace.Provider>
    </SearchEverywhere.Provider>
  );
}
