import { useState, type ReactNode } from "react";
import { pick } from "./api";
import { saveAppSettings, useAppSettings } from "./appSettings";
import { KeyList } from "./Reputation";
import { applyTheme, theme, type Theme } from "./theme";
import { TimeControl } from "./TimeControl";
import "./settings.css";

function Card({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <div className="st-card">
      <h3>{title}</h3>
      {hint && <p className="note">{hint}</p>}
      {children}
    </div>
  );
}

export function Settings({ onError }: { onError: (s: string) => void }) {
  const settings = useAppSettings();
  const [look, setLook] = useState<Theme>(theme);
  const save = (offline: boolean, cases: string) => saveAppSettings(offline, cases).catch((e) => onError(String(e)));

  return (
    <section className="page st-page">
      <h2>Settings</h2>

      <Card title="API keys" hint="Your own keys, kept encrypted for your Windows account. Nothing is sent until you ask for a check.">
        <KeyList />
      </Card>

      {settings && (
        <Card title="Privacy">
          <label className="check">
            <input type="checkbox" checked={settings.offline} onChange={(e) => save(e.target.checked, settings.cases)} />
            Work offline: send nothing anywhere
          </label>
          <p className="note">Stops online checks, the password lookup and the download of Windows symbols for memory images.</p>
        </Card>
      )}

      <Card title="Appearance">
        <div className="row st-line">
          <span>Theme</span>
          <select aria-label="Theme" value={look} onChange={(e) => (setLook(e.target.value as Theme), applyTheme(e.target.value as Theme))}>
            <option value="system">As Windows is set</option>
            <option value="dark">Dark</option>
            <option value="light">Light</option>
          </select>
        </div>
        <div className="row st-line"><TimeControl /></div>
      </Card>

      {settings && (
        <Card title="New cases" hint="The folder new cases are made in. Cases made before stay where they are.">
          <p className="st-path">{settings.cases_used}</p>
          <div className="row">
            <button onClick={() => pick({ directory: true, defaultPath: settings.cases_used })
              .then((p) => (typeof p === "string" ? save(settings.offline, p) : undefined), (e) => onError(String(e)))}>Change…</button>
            {settings.cases && <button onClick={() => save(settings.offline, "")}>Use the default</button>}
          </div>
        </Card>
      )}

      {settings && (
        <Card title="Your own lists and rules">
          <p className="note">Known-good hash sets are read from this folder:</p>
          <p className="st-path">{settings.hashsets}</p>
          <p className="note">The bundled Sigma and YARA rules are under this one; other rule folders are chosen on their own screens.</p>
          <p className="st-path">{settings.rules}</p>
        </Card>
      )}
    </section>
  );
}
