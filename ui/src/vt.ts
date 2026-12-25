// The VirusTotal batch runs outside any screen, so moving around the app does not stop it.
import { useSyncExternalStore } from "react";
import { api } from "./api";

type State = { running: boolean; done: number; total: number; detected: string[]; unknown: number; error: string };
const NONE: State = { running: false, done: 0, total: 0, detected: [], unknown: 0, error: "" };
let state = NONE;
let run = 0;
const listeners = new Set<() => void>();
const set = (next: Partial<State>) => {
  state = { ...state, ...next };
  listeners.forEach((l) => l());
};

export const useVt = () =>
  useSyncExternalStore((l) => (listeners.add(l), () => void listeners.delete(l)), () => state);

export function stopVt() {
  run++;
  if (state.running) set({ running: false });
}

/** Another case: the answers on screen are not about it. */
export function resetVt() {
  run++;
  set(NONE);
}

export async function startVt(files: [string, string][]) {
  const mine = ++run;
  set({ running: true, done: 0, total: files.length, detected: [], unknown: 0, error: "" });
  for (const [path, sha256] of files) {
    try {
      const report = await api.vtCheck(sha256);
      if (mine !== run) return;
      set({
        done: state.done + 1,
        unknown: state.unknown + (report.result === "unknown" ? 1 : 0),
        detected: report.result === "detected" ? [...state.detected, `${report.detections}/${report.engines}  ${path}`] : state.detected,
      });
    } catch (e) {
      if (mine === run) set({ running: false, error: String(e) });
      return;
    }
  }
  set({ running: false });
}
