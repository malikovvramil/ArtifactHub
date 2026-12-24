// Reputation checks: what was asked for runs outside any screen, so moving around does not stop
// it. Everything that sends starts from a click; core/src/ti.rs decides what may be sent.
import { useEffect, useSyncExternalStore } from "react";
import { api, type TiAsked, type TiItem, type TiPlan, type TiRequest, type TiRow, type TiService } from "./api";

export const SERVICES: [TiService, string][] = [["vt", "VirusTotal"], ["abuseipdb", "AbuseIPDB"], ["threatfox", "ThreatFox"]];
export const serviceName = (service: TiService) => SERVICES.find(([id]) => id === service)![1];

/** Names that end like a file, not like a domain. */
const FILE = /\.(exe|dll|sys|txt|log|dat|ini|xml|json|lnk|pf|db|sqlite|evtx?|tmp|bin|cab|msi|msp|inf|cat|mui|mun|nls|png|jpe?g|gif|bmp|ico|svg|pdf|docx?|xlsx?|pptx?|zip|rar|7z|gz|iso|img|vhdx?|ps1|psm1|psd1|bat|cmd|vbs|js|jsx|ts|html?|css|scr|cpl|ocx|drv|efi|etl|mdb|edb|reg|url|manifest|config|cfg|cache|bak|old|lock|jar|class|pdb|lib|obj|pyc?|ttf|otf|fon|wav|mp3|mp4|avi)$/i;

/** What a cell holds, when it is an indicator on its own. The core checks it again. */
export function indicatorIn(value: string): TiItem | undefined {
  const text = value.trim();
  if (!text || text.length > 2048 || /\s/.test(text)) return;
  if (/^(h(tt|xx)ps?|ftps?|wss?):\/\/./i.test(text)) return { kind: "url", value: text };
  if (/^[0-9a-f]+$/i.test(text)) {
    const kind = ({ 32: "md5", 40: "sha1", 64: "sha256" } as Record<number, string>)[text.length];
    return kind ? { kind, value: text } : undefined;
  }
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(:\d{1,5})?$/.exec(text);
  if (v4) return v4.slice(1, 5).every((n) => Number(n) <= 255) ? { kind: "ip", value: text } : undefined;
  const v6 = /^\[([0-9a-f:.]+)\](:\d{1,5})?$/i.exec(text)?.[1] ?? text;
  // Times and network cards have colons too.
  if (/^[0-9a-f:.]+$/i.test(v6) && v6 !== "::" && (v6.includes("::") || v6.split(":").length === 8)) return { kind: "ip", value: text };
  if (/^([a-z0-9_-]{1,63}\.)+([a-z]{2,24}|xn--[a-z0-9-]+)\.?$/i.test(text) && !FILE.test(text)) return { kind: "domain", value: text };
}

const listeners = new Set<() => void>();
const changed = () => listeners.forEach((l) => l());
const subscribe = (l: () => void) => (listeners.add(l), () => void listeners.delete(l));

// The keys. ThreatFox takes the abuse.ch key that MalwareBazaar has.
export type KeyName = "vt" | "abuseipdb" | "abusech";
export const KEY_OF: Record<TiService, KeyName> = { vt: "vt", abuseipdb: "abuseipdb", threatfox: "abusech" };
const KEY_CALLS = {
  vt: { has: api.vtHasKey, save: api.vtSetKey, forget: api.vtForgetKey },
  abuseipdb: { has: api.abuseHasKey, save: api.abuseSetKey, forget: api.abuseForgetKey },
  abusech: { has: api.mbHasKey, save: api.mbSetKey, forget: api.mbForgetKey },
};
let keys: Record<KeyName, boolean> | undefined;

export async function loadKeys() {
  const [vt, abuseipdb, abusech] = await Promise.all([KEY_CALLS.vt.has(), KEY_CALLS.abuseipdb.has(), KEY_CALLS.abusech.has()]);
  keys = { vt, abuseipdb, abusech };
  changed();
  return keys;
}
export const saveKey = (name: KeyName, key: string) => KEY_CALLS[name].save(key).then(loadKeys);
export const forgetKey = (name: KeyName) => KEY_CALLS[name].forget().then(loadKeys);
export function useKeys() {
  useEffect(() => void (keys || loadKeys().catch(() => {})), []);
  return useSyncExternalStore(subscribe, () => keys);
}

/** Goes up with every answer kept in the case, so that tables are read again. */
let version = 0;
export const useTiVersion = () => useSyncExternalStore(subscribe, () => version);

/** A new number ends everything that is waiting to be asked. */
let generation = 0;

/** One service after the other, the services side by side: the slow one holds up nobody. */
async function ask(plan: TiPlan, again: boolean, answered: (request: TiRequest, asked: TiAsked) => void) {
  const mine = generation;
  await Promise.all(SERVICES.map(async ([service]) => {
    let failed = 0;
    for (const request of plan.requests.filter((r) => r.service === service)) {
      if (mine !== generation) return;
      const asked = await api.tiAsk(plan.case, request, again)
        .catch((e): TiAsked => ({ row: null, error: String(e), give_up: true }));
      if (asked.row) version++;
      if (mine !== generation) return changed();
      answered(request, asked);
      changed();
      failed = asked.error ? failed + 1 : 0;
      // A refused key, a used-up limit or three failures in a row: the rest would fail too.
      if (asked.give_up || failed >= 3) return;
    }
  }));
}

export type Batch = {
  running: boolean;
  stopped: boolean;
  counts: { service: TiService; done: number; total: number }[];
  problems: string[];
  /** Answers that say malicious or suspicious. */
  flagged: number;
  /** VirusTotal's second requests, for the domains seen on IP addresses. */
  domains: number;
};
const IDLE: Batch = { running: false, stopped: false, counts: [], problems: [], flagged: 0, domains: 0 };
let batch = IDLE;
export const useBatch = () => useSyncExternalStore(subscribe, () => batch);

/** Send what a confirmed plan lists. */
export async function startBatch(plan: TiPlan, again: boolean) {
  if (batch.running) return;
  const counts = SERVICES.map(([service]) => ({ service, done: 0, total: plan.requests.filter((r) => r.service === service).length }))
    .filter((c) => c.total);
  const domains = plan.requests.filter((r) => r.service === "vt" && r.kind === "ip").length;
  batch = { ...IDLE, running: true, counts, domains };
  changed();
  const mine = generation;
  await ask(plan, again, (request, asked) => {
    const problem = asked.error && `${serviceName(request.service)}: ${asked.error}`;
    batch = {
      ...batch,
      counts: batch.counts.map((c) => (c.service === request.service ? { ...c, done: c.done + 1 } : c)),
      problems: problem && !batch.problems.includes(problem) ? [...batch.problems, problem].slice(-5) : batch.problems,
      flagged: batch.flagged + (asked.row && ["malicious", "suspicious"].includes(asked.row.verdict) ? 1 : 0),
    };
  });
  if (mine !== generation) return;
  batch = { ...batch, running: false };
  changed();
}

/** One indicator, shown in the side panel. */
/** `reading`: the case's kept answers are not here yet, so "none" can not be said. */
export type Look = { item: TiItem; sent: string; rows: TiRow[]; waiting: TiService[]; notes: string[]; busy: boolean; reading?: boolean };
const looks = new Map<number, Look>();
let lastLook = 0;
export const useLook = (id: number) => useSyncExternalStore(subscribe, () => looks.get(id));
const update = (id: number, next: Partial<Look>) => {
  const look = looks.get(id);
  if (!look) return;
  looks.set(id, { ...look, ...next });
  changed();
};
const fresh = (item: TiItem): Look => ({ item, sent: "", rows: [], waiting: [], notes: [], busy: false });

/** What the case already holds about it. Nothing is sent. */
export function showKept(item: TiItem): number {
  const id = ++lastLook;
  looks.set(id, { ...fresh(item), reading: true });
  api.tiResults([item]).then(([rows]) => update(id, { rows, reading: false }), (e) => update(id, { notes: [String(e)], reading: false }));
  return id;
}

/** Ask about one indicator now; with `again`, also what was answered before. */
export function checkOne(item: TiItem, again = false, id = ++lastLook): number {
  looks.set(id, { ...fresh(item), rows: looks.get(id)?.rows ?? [], busy: true });
  changed();
  const mine = generation;
  (async () => {
    const saved = await loadKeys();
    const services = SERVICES.map(([s]) => s).filter((s) => saved[KEY_OF[s]]);
    const plan = await api.tiPlan([item], null, services, again);
    const [rows] = await api.tiResults([item]);
    if (mine !== generation) return;
    const notes = plan.skipped.map((s) => `Not sent: ${s.reason}.`);
    const missing = SERVICES.filter(([s]) => !saved[KEY_OF[s]] && (s !== "abuseipdb" || item.kind === "ip")).map(([, name]) => name);
    if (!plan.skipped.length && missing.length) notes.push(`No API key saved for ${missing.join(", ")}.`);
    if (plan.unread) notes.push("Another computer of this case is busy, so its names could not be held back.");
    update(id, { rows, notes, sent: plan.requests[0]?.value ?? "", waiting: plan.requests.map((r) => r.service) });
    await ask(plan, again, (request, asked) => {
      const look = looks.get(id);
      if (!look) return;
      const name = serviceName(request.service);
      update(id, {
        waiting: look.waiting.filter((s) => s !== request.service),
        rows: asked.row ? [...look.rows.filter((r) => r.source !== name), asked.row] : look.rows,
        notes: asked.error ? [...look.notes, `${name}: ${asked.error}`] : look.notes,
      });
    });
  })().catch((e) => update(id, { notes: [String(e)] }))
    .finally(() => mine === generation && update(id, { busy: false, waiting: [] }));
  return id;
}

/** End the waiting; what was already sent stays in the case. */
export function stopChecks() {
  generation++;
  void api.tiStop();
  if (batch.running) batch = { ...batch, running: false, stopped: true };
  for (const [id, look] of looks) if (look.busy) looks.set(id, { ...look, busy: false, waiting: [] });
  changed();
}

/** Another case: what is on screen is not about it. */
export function resetTi() {
  stopChecks();
  batch = IDLE;
  looks.clear();
  changed();
}
