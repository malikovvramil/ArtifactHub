import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useTime } from "../time";
import "../views.css";

/** Ask the backend once per change of `key`; an answer that arrives late is dropped. */
export function useLoad<T>(load: () => Promise<T>, key: string) {
  const [state, setState] = useState<{ key?: string; data?: T; error?: string }>({});
  useEffect(() => {
    let current = true;
    load().then(
      (data) => current && setState({ key, data }),
      (e) => current && setState({ key, error: String(e) }),
    );
    return () => void (current = false);
  }, [key]);
  return state.key === key ? state : {};
}

/** Rewrites "YYYY-MM-DD HH:MM:SS UTC" (or "…THH:MM:SSZ") inside a text in the chosen time zone and date format. */
export function useTimeText() {
  const time = useTime();
  return (text: string) =>
    text.replace(/(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?: UTC|Z\b)/g, (_, at) => `${time.show(at)} ${time.utc ? "UTC" : time.zone}`);
}

export const Waiting = ({ error }: { error?: string }) =>
  error ? <p className="error" role="alert">{error}</p> : <p className="note" role="status">Loading…</p>;

export function CopyButton({ text, label = "Copy", disabled }: { text: string; label?: string; disabled?: boolean }) {
  const [done, setDone] = useState(false);
  useEffect(() => {
    if (!done) return;
    const timer = setTimeout(() => setDone(false), 1200);
    return () => clearTimeout(timer);
  }, [done]);
  return (
    <button type="button" disabled={disabled} onClick={() => navigator.clipboard.writeText(text).then(() => setDone(true))}>
      {done ? "Copied" : label}
    </button>
  );
}

// Open viewers and menus, the innermost last. Only that one answers Esc and Back.
const layers: symbol[] = [];

/**
 * Esc, Alt+Left and the mouse Back button close the innermost layer. They are caught
 * before the screen underneath sees them; so is Ctrl+F, which `onFind` may take over.
 */
export function useBack(onBack: () => void, onFind?: () => boolean) {
  const [me] = useState(() => Symbol());
  const actions = useRef({ onBack, onFind });
  actions.current = { onBack, onFind };

  useLayoutEffect(() => {
    layers.push(me);
    return () => void layers.splice(layers.indexOf(me), 1);
  }, []);

  useEffect(() => {
    const mine = (e: Event) => layers[layers.length - 1] === me && !e.defaultPrevented;
    const close = (e: Event) => {
      e.preventDefault();
      e.stopPropagation();
      actions.current.onBack();
    };
    const key = (e: KeyboardEvent) => {
      if (!mine(e)) return;
      if (e.key === "Escape" || (e.altKey && e.key === "ArrowLeft")) close(e);
      else if (e.ctrlKey && e.key.toLowerCase() === "f") {
        e.stopPropagation();
        if (actions.current.onFind?.()) e.preventDefault();
      }
    };
    const mouse = (e: MouseEvent) => {
      if (e.button === 3 && mine(e)) close(e);
    };
    window.addEventListener("keydown", key, true);
    window.addEventListener("mouseup", mouse, true);
    return () => {
      window.removeEventListener("keydown", key, true);
      window.removeEventListener("mouseup", mouse, true);
    };
  }, []);
}
