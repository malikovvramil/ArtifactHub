// Reputation checks on screen: the API keys, the question before sending, progress and answers.
import { useEffect, useRef, useState } from "react";
import { api, type IocFilter, type TiItem, type TiPlan, type TiRow, type TiService } from "./api";
import {
  checkOne, forgetKey, KEY_OF, saveKey, SERVICES, serviceName, startBatch, stopChecks, useBatch, useKeys, useLook,
  type KeyName,
} from "./ti";
import { useVt } from "./vt";
import "./reputation.css";

/** Seconds between VirusTotal requests with a free key (core/src/virustotal.rs). */
const VT_GAP = 15.5;
const DAILY: Partial<Record<TiService, number>> = { vt: 500, abuseipdb: 1000 };
const minutes = (requests: number) => Math.max(1, Math.ceil((requests * VT_GAP) / 60));

function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => dialog.current!.showModal(), []);
  return (
    // Escape closes this and not also the panel behind it.
    <dialog ref={dialog} className="ask" aria-label={title} onKeyDown={(e) => e.stopPropagation()}
      // A dialog opened from this one closes by itself.
      onClose={(e) => e.target === e.currentTarget && onClose()}>
      <div className="row ask-head">
        <h2>{title}</h2>
        <button onClick={onClose}>Close</button>
      </div>
      {children}
    </dialog>
  );
}

const KEYS: [KeyName, string, string][] = [
  ["vt", "VirusTotal", "Free account at virustotal.com, then your name, API key. 4 lookups a minute and 500 a day; not for business work."],
  ["abuseipdb", "AbuseIPDB", "Free account at abuseipdb.com, then Account, API, Create Key. 1,000 IP checks a day."],
  ["abusech", "abuse.ch (ThreatFox, MalwareBazaar)", "Free Auth-Key from auth.abuse.ch. Fair use, not for commercial use."],
];

function KeyRow({ name, title, hint, locked }: { name: KeyName; title: string; hint: string; locked: boolean }) {
  const has = useKeys()?.[name];
  const [key, setKey] = useState("");
  const [error, setError] = useState("");
  const done = () => (setKey(""), setError(""));
  const failed = (e: unknown) => setError(String(e));
  const save = () => saveKey(name, key).then(done, failed);
  return (
    <section>
      <strong>{title}</strong>
      <p className="note">{hint}</p>
      {has === false && (
        <div className="row">
          <input type="password" aria-label={`${title} API key`} placeholder="Paste your API key" value={key} autoComplete="off"
            onChange={(e) => setKey(e.target.value)} onKeyDown={(e) => e.key === "Enter" && key && save()} />
          <button className="primary" disabled={!key} onClick={save}>Save</button>
        </div>
      )}
      {has && (
        <div className="row">
          <span>Key saved</span>
          <button disabled={locked} onClick={() => forgetKey(name).then(done, failed)}>Remove</button>
        </div>
      )}
      {error && <p className="note" role="alert">{error}</p>}
    </section>
  );
}

/** Where the keys are entered and removed, in Settings and behind "API keys…". */
export function KeyList() {
  const busy = useBatch().running;
  const vtBusy = useVt().running;
  return (
    <>
      {KEYS.map(([name, title, hint]) => (
        <KeyRow key={name} name={name} title={title} hint={hint} locked={busy || (name === "vt" && vtBusy)} />
      ))}
    </>
  );
}

export function KeysButton() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button title="Enter or remove the VirusTotal, AbuseIPDB and abuse.ch keys" onClick={() => setOpen(true)}>API keys…</button>
      {open && (
        <Modal title="API keys" onClose={() => setOpen(false)}>
          <p className="note">Each key is your own and is kept encrypted for your Windows account.</p>
          <KeyList />
        </Modal>
      )}
    </>
  );
}

const TONE: Record<string, string> = { malicious: "bad", suspicious: "warn", reported: "warn", unknown: "dim" };
const SHORT: Record<string, string> = { VirusTotal: "VT", AbuseIPDB: "Abuse", ThreatFox: "TF" };

/** The answers about one indicator, each as a small coloured tag. */
export function Chips({ rows }: { rows: TiRow[] }) {
  return (
    <>
      {rows.map((r) => (
        <span key={r.source} className={`chip ${TONE[r.verdict] ?? ""}`} title={`${r.source}: ${r.verdict}${r.details ? `\n${r.details}` : ""}`}>
          {SHORT[r.source] ?? r.source} {r.score || (r.verdict === "not listed" ? "–" : r.verdict)}
        </span>
      ))}
    </>
  );
}

/** Says what a check would send, and sends only when told to. */
export function CheckDialog({ items, filter, onClose }: { items: TiItem[]; filter: IocFilter | null; onClose: () => void }) {
  const keys = useKeys();
  const [off, setOff] = useState<TiService[]>([]);
  const [again, setAgain] = useState(false);
  const [plan, setPlan] = useState<TiPlan>();
  const [error, setError] = useState("");
  const running = useBatch().running;
  const services = SERVICES.map(([s]) => s).filter((s) => keys?.[KEY_OF[s]] && !off.includes(s));

  useEffect(() => {
    if (!keys) return;
    let current = true;
    setPlan(undefined);
    api.tiPlan(items, filter, services, again).then(
      (p) => current && (setPlan(p), setError("")),
      (e) => current && setError(String(e)),
    );
    return () => void (current = false);
  }, [keys, off, again]);

  const count = (service: TiService) => plan?.requests.filter((r) => r.service === service).length ?? 0;
  // VirusTotal is asked twice about an address: the second time for the domains seen on it.
  const domains = plan?.requests.filter((r) => r.service === "vt" && r.kind === "ip").length ?? 0;
  const send = () => {
    void startBatch(plan!, again);
    onClose();
  };
  return (
    <Modal title="Check reputation" onClose={onClose}>
      <p className="note">
        Only the values themselves are sent, URLs without user info, query string and fragment. Private addresses, internal names
        and the names of this case's computers and users are not sent.
      </p>
      {SERVICES.map(([service, name]) => {
        const has = !!keys?.[KEY_OF[service]];
        const n = count(service);
        const sent = service === "vt" ? n + domains : n;
        return (
          <label key={service} className="check">
            <input type="checkbox" checked={has && !off.includes(service)} disabled={!has}
              onChange={(e) => setOff(e.target.checked ? off.filter((s) => s !== service) : [...off, service])} />
            <strong>{name}</strong>
            <span>
              {keys && !has && "no API key saved"}
              {has && !off.includes(service) && plan && `${n.toLocaleString()} to send`}
              {service === "vt" && domains > 0 && `, and ${domains.toLocaleString()} more for the domains seen on IP addresses`}
              {service === "vt" && sent > 0 && `, about ${minutes(sent)} min (4 a minute)`}
              {sent > (DAILY[service] ?? Infinity) && `; a free key stops at ${DAILY[service]!.toLocaleString()} a day`}
            </span>
          </label>
        );
      })}
      <label className="check">
        <input type="checkbox" checked={again} onChange={(e) => setAgain(e.target.checked)} />
        Ask again about what was already answered
        {!again && !!plan?.known && ` (${plan.known.toLocaleString()} kept answers are not asked)`}
      </label>
      {!!plan?.left_out && <p className="note">{plan.left_out.toLocaleString()} more are listed; one check takes the first 5,000.</p>}
      {!!plan?.unread && <p className="note" role="alert">Another computer of this case is busy, so its names can not be held back.</p>}
      {!!plan?.skipped_total && (
        <details>
          <summary>{plan.skipped_total.toLocaleString()} values are not sent</summary>
          <ul className="skipped">
            {plan.skipped.map((s, i) => <li key={i}><code>{s.value}</code> {s.reason}</li>)}
          </ul>
        </details>
      )}
      {error && <p className="note" role="alert">{error}</p>}
      <div className="row">
        <button className="primary" disabled={!plan?.requests.length || running} onClick={send}>
          {plan ? `Send ${(plan.requests.length + domains).toLocaleString()} requests` : "Counting…"}
        </button>
        <button onClick={onClose}>Cancel</button>
        <KeysButton />
      </div>
    </Modal>
  );
}

/** How far the running check is, with Stop. */
export function BatchLine() {
  const batch = useBatch();
  if (!batch.counts.length) return null;
  const vt = batch.counts.find((c) => c.service === "vt");
  return (
    <div className="note full batch" role="status">
      <span>
        {batch.running ? "Checking:" : batch.stopped ? "Stopped." : "Check ended."}{" "}
        {batch.counts.map((c) => `${serviceName(c.service)} ${c.done} of ${c.total}`).join(" · ")}
        {batch.running && vt && vt.done < vt.total && `, about ${minutes(Math.ceil((vt.total - vt.done) * (1 + batch.domains / vt.total)))} min left`}
        {batch.flagged > 0 && ` · ${batch.flagged} malicious or suspicious`}
      </span>
      {batch.running && <button onClick={stopChecks}>Stop</button>}
      {batch.problems.map((p) => <span key={p} role="alert">{p}</span>)}
    </div>
  );
}

/** The side panel about one indicator. */
export function ReputationPanel({ id, onClose }: { id: number; onClose: () => void }) {
  const look = useLook(id);
  const [error, setError] = useState("");
  if (!look) return null;
  const { item, rows, waiting, notes, busy, sent, reading } = look;
  const open = (service: TiService) => (
    <button title="Opens in your browser. No key needed." onClick={() => (setError(""), api.tiOpen(service, item.kind, item.value).catch((e) => setError(String(e))))}>
      Open on {serviceName(service)}
    </button>
  );
  return (
    <div className="facets reputation">
      <div className="row">
        <strong>Reputation</strong>
        <button onClick={onClose}>Close</button>
      </div>
      <p className="value-shown">{item.value}</p>
      {sent && sent !== item.value && <p className="note">Sent as {sent}</p>}
      {rows.map((r) => (
        <section key={r.source}>
          <p>
            <strong>{r.source}</strong> <span className={`chip ${TONE[r.verdict] ?? ""}`}>{r.verdict}</span> {r.score}
          </p>
          {r.details && <p className="note">{r.details}</p>}
          <p className="note">Asked {r.checked} UTC</p>
        </section>
      ))}
      {waiting.map((s) => (
        <p className="note" role="status" key={s}>
          Asking {serviceName(s)}…{s === "vt" && " It can wait: a free key allows 4 a minute."}
        </p>
      ))}
      {reading && <p className="note" role="status">Reading the case's answers…</p>}
      {!reading && !busy && !rows.length && !notes.length && <p className="note">Nothing has been asked about it in this case.</p>}
      {notes.map((n) => <p className="note" role="alert" key={n}>{n}</p>)}
      <div className="row actions">
        {busy
          ? <button title="Stops every reputation check that is still waiting" onClick={stopChecks}>Stop</button>
          : (
            <>
              <button title="Sends only this value to the services you have a key for" onClick={() => checkOne(item, false, id)}>Check</button>
              {rows.length > 0 && <button title="Sends it again, though it was answered before" onClick={() => checkOne(item, true, id)}>Ask again</button>}
            </>
          )}
        <KeysButton />
      </div>
      <div className="row actions">
        {open("vt")}
        {item.kind === "ip" && open("abuseipdb")}
      </div>
      {error && <p className="note" role="alert">{error}</p>}
    </div>
  );
}
