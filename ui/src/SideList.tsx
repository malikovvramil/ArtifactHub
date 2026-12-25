import { useEffect, useRef, useState, type ReactNode } from "react";

/** The left list of a screen. It can be put away, by the button or Ctrl+B, to give the table its width. */
export function SideList({ name, children }: { name: string; children: ReactNode }) {
  const key = `list:${name}`;
  const [open, setOpen] = useState(() => localStorage.getItem(key) !== "closed");
  const nav = useRef<HTMLElement>(null);

  useEffect(() => localStorage.setItem(key, open ? "open" : "closed"), [open]);
  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      if (!e.ctrlKey || e.altKey || e.shiftKey || e.code !== "KeyB") return;
      // Lists of other tabs stay mounted but hidden, and an open viewer covers the list behind it.
      const dialog = document.querySelector("dialog[open]");
      if (dialog && !dialog.contains(nav.current)) return;
      if (!nav.current?.checkVisibility({ visibilityProperty: true })) return;
      e.preventDefault();
      setOpen((o) => !o);
    };
    window.addEventListener("keydown", press);
    return () => window.removeEventListener("keydown", press);
  }, []);

  const what = `${open ? "Hide" : "Show"} the list (Ctrl+B)`;
  return (
    <nav ref={nav} className={open ? "list" : "list closed"} aria-label={name}>
      <button className="side-toggle" title={what} aria-label={what} aria-expanded={open} onClick={() => setOpen(!open)}>
        <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" fill="none" stroke="currentColor">
          <rect x="1.5" y="2.5" width="13" height="11" rx="2" />
          <path d="M6 2.5v11" />
        </svg>
      </button>
      {children}
    </nav>
  );
}
