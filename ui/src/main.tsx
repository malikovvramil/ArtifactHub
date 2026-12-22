import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

type AppInfo = { version: string; python: string };

declare global {
  interface Window {
    pywebview?: { api?: { app_info?: () => Promise<AppInfo> } };
  }
}

function App() {
  const [info, setInfo] = useState<AppInfo | null>(null);

  useEffect(() => {
    const load = () => window.pywebview?.api?.app_info?.().then(setInfo);
    load();
    window.addEventListener("pywebviewready", load);
    return () => window.removeEventListener("pywebviewready", load);
  }, []);

  return (
    <main>
      <h1>ArtifactHub</h1>
      <p id="status">{info ? `v${info.version} · Python ${info.python}` : "Starting…"}</p>
    </main>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
