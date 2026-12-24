// The app-wide choices, shared so that every screen sees a change at once.
import { useEffect, useSyncExternalStore } from "react";
import { api, type AppSettings } from "./api";

let current: AppSettings | undefined;
let asked = false;
const listeners = new Set<() => void>();
const set = (next: AppSettings) => {
  current = next;
  listeners.forEach((tell) => tell());
};
const subscribe = (tell: () => void) => {
  listeners.add(tell);
  return () => void listeners.delete(tell);
};

export const saveAppSettings = (offline: boolean, cases: string) => api.saveSettings(offline, cases).then(set);

export function useAppSettings() {
  useEffect(() => {
    if (asked) return;
    asked = true;
    api.settings().then(set, () => void (asked = false));
  }, []);
  return useSyncExternalStore(subscribe, () => current);
}
