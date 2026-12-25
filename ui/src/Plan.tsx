import type { ReactNode } from "react";
import type { Plan, PlanItem } from "./api";
import "./jobs.css";

const KINDS: Record<PlanItem["kind"], string> = {
  disk: "Disk", memory: "Memory image", pagefile: "Pagefile", capture: "Network capture", autoruns: "Autoruns listing", ignored: "Not read",
};

const size = (bytes: number) =>
  !bytes ? "" : bytes >= 1e9 ? `${(bytes / 1e9).toFixed(1)} GB` : bytes >= 1e6 ? `${Math.round(bytes / 1e6)} MB` : `${Math.ceil(bytes / 1e3)} KB`;

/** A computer holds one disk, one memory image, one pagefile and one capture. */
const twice = (plan: Plan) => {
  const seen = new Set<string>();
  for (const item of plan.items) {
    if (!item.include || item.computer === null || item.kind === "autoruns") continue;
    const key = `${item.computer} ${item.kind}`;
    if (seen.has(key)) return `${plan.computers[item.computer].name} has two of "${KINDS[item.kind]}" ticked: give one another computer, or untick it`;
    seen.add(key);
  }
  return "";
};

type Props = {
  plan: Plan;
  setPlan: (plan: Plan | undefined) => void;
  busy: boolean;
  offline: boolean;
  setOffline: (offline: boolean) => void;
  onRun: () => void;
  /** What to run, chosen under the files. */
  children?: ReactNode;
  /** False while the choice leaves a ticked file with nothing to run. */
  ready: boolean;
};

/** What a folder of evidence holds, each file with its computer, and one button to read it all. */
export function PlanView({ plan, setPlan, busy, offline, setOffline, onRun, children, ready }: Props) {
  const change = (at: number, to: Partial<PlanItem>, computers = plan.computers) =>
    setPlan({ ...plan, computers, items: plan.items.map((item, i) => (i === at ? { ...item, ...to } : item)) });
  const assign = (at: number, value: string) => {
    if (value === "new") {
      const stem = plan.items[at].name.split(/[\\/]/).pop()!.replace(/\.[^.]*$/, "");
      change(at, { computer: plan.computers.length, include: true }, [...plan.computers, { name: stem, folder: null }]);
    } else {
      change(at, value === "" ? { computer: null, include: false } : { computer: Number(value), include: true });
    }
  };
  const read = plan.items.map((item, at) => ({ item, at })).filter(({ item }) => item.kind !== "ignored");
  const others = plan.items.filter((item) => item.kind === "ignored");
  const ticked = read.filter(({ item }) => item.include).length;
  const problem = twice(plan);
  const unknown = read.some(({ item }) => item.computer === null);

  return (
    <div className="plan">
      <strong>{plan.folder}</strong>
      {read.length === 0 ? <p className="note">No disk image, memory image, capture or Autoruns listing was found in this folder.</p> : (
        <table>
          <thead><tr><th>Read</th><th>File</th><th>What it is</th><th>Computer</th><th>Note</th></tr></thead>
          <tbody>
            {read.map(({ item, at }) => (
              <tr key={item.path}>
                <td>
                  <input type="checkbox" aria-label={item.name} disabled={busy || item.computer === null} checked={item.include}
                    onChange={(e) => change(at, { include: e.target.checked })} />
                </td>
                <td className="name" title={item.path}>{item.name}</td>
                <td>{KINDS[item.kind]} <span className="note">{size(item.size)}</span></td>
                <td>
                  <select aria-label={`Computer of ${item.name}`} disabled={busy} value={item.computer ?? ""} onChange={(e) => assign(at, e.target.value)}>
                    <option value="">— choose —</option>
                    {plan.computers.map((c, i) => <option key={i} value={i}>{c.name}{c.folder ? "" : " (new)"}</option>)}
                    <option value="new">New computer</option>
                  </select>
                </td>
                <td className="why note">{item.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {unknown && <p className="note">Files with no computer chosen are not read.</p>}
      {others.length > 0 && (
        <details>
          <summary>{others.length} other files, not read</summary>
          <ul>{others.map((item, i) => <li key={i}>{item.name} <span className="note">{item.note}</span></li>)}</ul>
        </details>
      )}
      {read.some(({ item }) => item.include && item.kind === "memory") && (
        <label className="check" title="Without this, Windows symbol files are fetched from Microsoft the first time. Only their name and ID are sent.">
          <input type="checkbox" checked={offline} disabled={busy} onChange={(e) => setOffline(e.target.checked)} />
          Offline: do not download Windows symbols
        </label>
      )}
      {children}
      {problem && <p className="error" role="alert">{problem}</p>}
      <div className="row">
        <button className="primary" disabled={busy || !ticked || !!problem || !ready} onClick={onRun}>Run</button>
        <button disabled={busy} onClick={() => setPlan(undefined)}>Discard</button>
        <span className="note">Disks, memory and captures are read side by side, as many at once as this computer can take.</span>
      </div>
    </div>
  );
}
