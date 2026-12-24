// Finding the passwords behind the case's hashes: with a wordlist on this computer, or on ntlm.pw
// when asked for. One search runs at a time, and every place that offers it shows the same one.
import { useState, useSyncExternalStore } from "react";
import { api, listen, pick } from "./api";
import { Busy } from "./Busy";

/** The tables a check reads and writes (core/src/crack.rs). */
export const HASH_TABLES = ["ntds_accounts", "sam_accounts", "cached_logons"];

/** done: counts the searches that have ended, so that tables are read again. */
type State = { busy: string; cancelling: boolean; line: string; note: string; failed: boolean; done: number };
const IDLE = { busy: "", cancelling: false, line: "", note: "", failed: false };

let current: State = { ...IDLE, done: 0 };
const listeners = new Set<() => void>();
const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => void listeners.delete(listener);
};
const set = (next: Partial<State>) => {
  current = { ...current, ...next };
  listeners.forEach((listener) => listener());
};

/** Another case is open: what the last check said does not belong to it. */
export const forgetPasswordCheck = () => {
  if (!current.busy) set(IDLE);
};

/** Changes whenever a check ends. */
export const useChecked = () => useSyncExternalStore(subscribe, () => current.done);

const found = (n: number, of: number) =>
  `Password found for ${n.toLocaleString()} of ${of.toLocaleString()} account${of === 1 ? "" : "s"}.`;

/** Run one search, showing its progress; `task` returns what to say at the end. */
async function run(label: string, task: () => Promise<string>) {
  if (current.busy) return;
  set({ ...IDLE, busy: label });
  let stop: (() => void) | undefined;
  try {
    stop = await listen<string>("progress", (e) => set({ line: e.payload }));
    set({ note: await task() });
  } catch (e) {
    const cancelled = String(e) === "cancelled";
    set({ note: cancelled ? "Cancelled. Passwords found until then are kept." : String(e), failed: !cancelled });
  } finally {
    stop?.();
    set({ busy: "", cancelling: false, line: "", done: current.done + 1 });
  }
}

async function check() {
  const wordlist = await pick({
    title: "Choose a wordlist",
    filters: [{ name: "Wordlist", extensions: ["txt", "lst", "dic"] }, { name: "All files", extensions: ["*"] }],
  });
  if (typeof wordlist !== "string") return;
  await run("Checking passwords…", async () => {
    const done = await api.checkPasswords(wordlist);
    return found(done.found, done.accounts);
  });
}

const lookUp = () =>
  run("Asking ntlm.pw…", async () => {
    const done = await api.lookupPasswords();
    const said = `${found(done.found, done.accounts)} ${done.asked.toLocaleString()} hashes looked up.`;
    if (!done.unasked) return said;
    const wait = done.wait ? ` Try again in ${Math.ceil(done.wait / 60)} min.` : " Try again later.";
    return `${said} The free quota is used up, ${done.unasked.toLocaleString()} were not asked.${wait}`;
  });

const cancel = () => {
  set({ cancelling: true });
  api.cancel().catch((e) => set({ note: String(e), failed: true }));
};

export function PasswordCheck() {
  const state = useSyncExternalStore(subscribe, () => current);
  // Nothing is sent before the warning has been answered, and it is asked every time.
  const [asking, setAsking] = useState(false);
  const fail = (e: unknown) => set({ note: String(e), failed: true });
  return (
    <div className="passwords full">
      <div className="row">
        <button disabled={!!state.busy} title="Tries every line of a wordlist you choose against the NT and cached logon hashes. Nothing is sent anywhere."
          onClick={() => check().catch(fail)}>
          Check passwords…
        </button>
        <button disabled={!!state.busy} title="Looks the NT hashes up on ntlm.pw, a free website" onClick={() => setAsking(true)}>
          Look up online…
        </button>
        {state.note
          ? <span className={state.failed ? "error" : "note"} role="status">{state.note}</span>
          : <span className="note">wordlist: stays on this computer</span>}
      </div>
      {asking && !state.busy && (
        <div className="row" role="alertdialog" aria-label="Send hashes to ntlm.pw?">
          <span className="note">
            The hashes leave this computer and are as sensitive as passwords. The first half of each NT hash goes to the
            website ntlm.pw, without user names.
          </span>
          <button onClick={() => { setAsking(false); lookUp().catch(fail); }}>Send to ntlm.pw</button>
          <button onClick={() => setAsking(false)}>Don't send</button>
        </div>
      )}
      {state.busy && <Busy label={state.busy} line={state.line} onCancel={cancel} cancelling={state.cancelling} />}
    </div>
  );
}
