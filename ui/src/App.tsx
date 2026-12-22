import { useEffect, useState } from "react";
import { api } from "./api";
import { CaseScreen } from "./Case";
import { Search } from "./Search";
import { Tables } from "./Tables";
import { Timeline } from "./Timeline";

const TABS = ["Case", "Search", "Timeline", "Artifacts", "Files", "Tool runs", "EZ tools"] as const;
type Tab = (typeof TABS)[number];

export function App() {
  const [tab, setTab] = useState<Tab>("Case");
  const [folder, setFolder] = useState("");
  const [evidence, setEvidence] = useState("");
  const [opened, setOpened] = useState(false);
  const [error, setError] = useState("");
  const [gui, setGui] = useState<string[]>([]);
  // A search result opens its view with the words already filled in.
  const [jump, setJump] = useState<{ source: string; text: string }>();
  const go = (t: Tab) => {
    setJump(undefined);
    setError("");
    setTab(t);
  };
  const openHit = (source: string, text: string) => {
    setJump({ source, text });
    setTab(source === "events" ? "Timeline" : source === "files" ? "Files" : "Artifacts");
  };
  const initial = jump && { text: jump.text };

  useEffect(() => void api.defaultCaseFolder().then(setFolder), []);
  useEffect(() => {
    if (tab === "EZ tools" && gui.length === 0) api.guiTools().then(setGui, (e) => setError(String(e)));
  }, [tab]);

  return (
    <>
      <header>
        <strong>ArtifactHub</strong>
        <nav>
          {TABS.map((t) => (
            <button
              key={t}
              className={t === tab ? "selected" : undefined}
              disabled={!opened && t !== "Case" && t !== "EZ tools"}
              onClick={() => go(t)}
            >
              {t}
            </button>
          ))}
        </nav>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      {/* Kept mounted so the run log survives switching tabs. */}
      <div hidden={tab !== "Case"} className="fill">
        <CaseScreen
          folder={folder} setFolder={(f) => { setFolder(f); setOpened(false); }}
          evidence={evidence} setEvidence={setEvidence}
          onError={setError} onOpened={() => { setOpened(true); setTab("Timeline"); }}
        />
      </div>
      {/* Kept mounted so the results stay while you look at one of them. */}
      {opened && (
        <div hidden={tab !== "Search"} className="fill"><Search active={tab === "Search"} onOpen={openHit} onError={setError} /></div>
      )}
      {tab === "Timeline" && <Timeline initial={initial} onError={setError} />}
      {tab === "Artifacts" && <Tables open={jump?.source} initial={initial} onError={setError} />}
      {tab === "Files" && <Tables key="files" fixed="files" initial={initial} onError={setError} />}
      {tab === "Tool runs" && <Tables key="jobs" fixed="jobs" onError={setError} />}
      {tab === "EZ tools" && (
        <section className="page">
          {gui.map((name) => (
            <button key={name} onClick={() => api.openTool(name).catch((e) => setError(String(e)))}>
              Open {name.replace(".exe", "")}
            </button>
          ))}
        </section>
      )}
    </>
  );
}
