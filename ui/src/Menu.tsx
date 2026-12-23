import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import "./menu.css";

export type MenuItem =
  | "-"
  | {
      label: string;
      run?: () => void;
      /** Shown on hover, or with the Right arrow. */
      items?: MenuEntry[];
      title?: string;
      /** Makes the item a switch and says whether it is on. */
      checked?: boolean;
      /** Stays open after a click, for switches. */
      keepOpen?: boolean;
      /** A small dim note at the right, such as a count. */
      note?: string;
      /** A field that filters or takes input is not an item; put it in the panel instead. */
      disabled?: boolean;
    };
/** Leave out what cannot be used: false, null and undefined are dropped. */
export type MenuEntry = MenuItem | false | null | undefined;

/** Drops the empty entries, submenus with nothing in them and doubled or outer separators. */
function tidy(entries: MenuEntry[]): MenuItem[] {
  const kept = entries.filter((e): e is MenuItem => !!e && (e === "-" || !e.items || tidy(e.items).length > 0));
  return kept.filter((e, i) => e !== "-" || (i > 0 && i < kept.length - 1 && kept[i - 1] !== "-"));
}

const buttons = (list: HTMLElement) =>
  [...list.querySelectorAll<HTMLButtonElement>(":scope > button:not(:disabled)")];

type ListProps = {
  items: MenuItem[];
  /** Where the list wants to be: its left edge, its top, and the edge to flip to when there is no room. */
  x: number;
  y: number;
  flip: number;
  label?: string;
  focus: boolean;
  close: () => void;
  back?: () => void;
};

function List({ items, x, y, flip, label, focus, close, back }: ListProps) {
  const list = useRef<HTMLDivElement>(null);
  const [at, setAt] = useState<{ left: number; top: number }>();
  const [sub, setSub] = useState<{ index: number; x: number; y: number; flip: number; focus: boolean }>();
  const timer = useRef(0);
  const checks = items.some((i) => i !== "-" && i.checked !== undefined);

  useLayoutEffect(() => {
    const box = list.current!.getBoundingClientRect();
    const left = x + box.width <= window.innerWidth - 4 ? x : Math.max(4, flip - box.width);
    const top = Math.max(4, Math.min(y, window.innerHeight - box.height - 4));
    setAt({ left, top });
  }, [x, y, flip, items.length]);
  useEffect(() => {
    if (at && focus) buttons(list.current!)[0]?.focus();
  }, [at !== undefined, focus]);
  useEffect(() => () => clearTimeout(timer.current), []);

  const open = (index: number, button: HTMLElement, focus: boolean) => {
    clearTimeout(timer.current);
    const box = button.getBoundingClientRect();
    setSub({ index, x: box.right - 2, y: box.top - 5, flip: box.left + 2, focus });
  };
  // A short wait, so that moving slantwise into a submenu does not close it.
  const hover = (index: number, button: HTMLElement, has: boolean) => {
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => (has ? open(index, button, false) : setSub(undefined)), sub ? 250 : 80);
  };

  const key = (e: React.KeyboardEvent) => {
    const all = buttons(list.current!);
    const here = all.indexOf(document.activeElement as HTMLButtonElement);
    const move = (to: number) => all[(to + all.length) % all.length]?.focus();
    if (e.key === "ArrowDown") move(here + 1);
    else if (e.key === "ArrowUp") move(here < 0 ? -1 : here - 1);
    else if (e.key === "Home") move(0);
    else if (e.key === "End") move(-1);
    else if (e.key === "ArrowRight" && all[here]?.dataset.index) {
      const index = Number(all[here].dataset.index);
      const item = items[index];
      if (item !== "-" && item.items) open(index, all[here], true);
    } else if (e.key === "ArrowLeft" && back) back();
    else return;
    e.preventDefault();
    e.stopPropagation();
  };

  const child = sub && items[sub.index];
  return (
    <>
      <div ref={list} className="menu" role="menu" aria-label={label} tabIndex={-1} onKeyDown={key}
        style={at ?? { left: x, top: y, visibility: "hidden" }}
        onPointerEnter={() => clearTimeout(timer.current)}>
        {items.map((item, i) =>
          item === "-" ? (
            <hr key={i} />
          ) : (
            <button key={i} data-index={i} disabled={item.disabled} title={item.title}
              role={item.checked === undefined ? "menuitem" : "menuitemcheckbox"}
              aria-checked={item.checked} aria-haspopup={item.items ? "menu" : undefined}
              aria-expanded={item.items ? sub?.index === i : undefined}
              className={sub?.index === i ? "open" : undefined}
              onPointerEnter={(e) => hover(i, e.currentTarget, !!item.items)}
              onClick={(e) => {
                if (item.items) return open(i, e.currentTarget, e.detail === 0);
                item.run?.();
                if (!item.keepOpen) close();
              }}>
              {checks && <span className="mark">{item.checked ? "✓" : ""}</span>}
              <span className="label">{item.label}</span>
              {item.note !== undefined && <span className="dim">{item.note}</span>}
              {item.items && <span className="arrow">▸</span>}
            </button>
          ),
        )}
      </div>
      {sub && child && child !== "-" && child.items && (
        <List key={sub.index} items={tidy(child.items)} x={sub.x} y={sub.y} flip={sub.flip} label={child.label}
          focus={sub.focus} close={close}
          back={() => {
            setSub(undefined);
            list.current?.querySelector<HTMLButtonElement>(`:scope > button[data-index="${sub.index}"]`)?.focus();
          }} />
      )}
    </>
  );
}

type Props = {
  x: number;
  y: number;
  items: MenuEntry[];
  onClose: () => void;
  label?: string;
  /** Pressing this element does not count as pressing outside. */
  anchor?: HTMLElement | null;
};

/**
 * A right-click or drop-down menu with hover submenus. It closes on Escape, on a press or a scroll
 * outside it and when the window loses focus, so two are never open at once.
 */
export function Menu({ x, y, items, onClose, label, anchor }: Props) {
  const root = useRef<HTMLDivElement>(null);
  const closing = useRef(onClose);
  closing.current = onClose;
  const shown = tidy(items);

  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    root.current?.querySelector<HTMLElement>(".menu")?.focus({ preventScroll: true });
    const close = () => closing.current();
    const outside = (e: Event) => {
      const target = e.target as Node;
      if (!root.current?.contains(target) && !anchor?.contains(target)) close();
    };
    const key = (e: KeyboardEvent) => {
      // Caught first, so that Escape closes the menu and not also the panel behind it.
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        close();
      } else if (e.altKey || e.ctrlKey) close();
    };
    window.addEventListener("pointerdown", outside, true);
    window.addEventListener("contextmenu", outside, true);
    window.addEventListener("wheel", outside, true);
    window.addEventListener("keydown", key, true);
    window.addEventListener("resize", close);
    window.addEventListener("blur", close);
    return () => {
      window.removeEventListener("pointerdown", outside, true);
      window.removeEventListener("contextmenu", outside, true);
      window.removeEventListener("wheel", outside, true);
      window.removeEventListener("keydown", key, true);
      window.removeEventListener("resize", close);
      window.removeEventListener("blur", close);
      // Back to where the user was, unless they or the chosen item moved elsewhere.
      if (root.current?.contains(document.activeElement) || document.activeElement === document.body)
        before?.focus({ preventScroll: true });
    };
  }, []);

  if (shown.length === 0) return null;
  return createPortal(
    <div ref={root} onContextMenu={(e) => e.preventDefault()} onClick={(e) => e.stopPropagation()}>
      <List items={shown} x={x} y={y} flip={x} label={label} focus={false} close={onClose} />
    </div>,
    // A modal viewer is drawn above the page and takes all clicks, so the menu must be inside it.
    [...document.querySelectorAll("dialog:modal")].pop() ?? document.body,
  );
}

type ButtonProps = {
  label: React.ReactNode;
  items: MenuEntry[];
  title?: string;
  className?: string;
  disabled?: boolean;
};

/** A button that drops a menu under itself. */
export function MenuButton({ label, items, title, className, disabled }: ButtonProps) {
  const [at, setAt] = useState<{ x: number; y: number }>();
  const button = useRef<HTMLButtonElement>(null);
  return (
    <>
      <button ref={button} type="button" className={className} title={title} disabled={disabled}
        aria-haspopup="menu" aria-expanded={!!at}
        onClick={(e) => {
          e.stopPropagation();
          if (at) return setAt(undefined);
          const box = e.currentTarget.getBoundingClientRect();
          setAt({ x: box.left, y: box.bottom + 2 });
        }}>
        {label}
      </button>
      {at && <Menu x={at.x} y={at.y} items={items} anchor={button.current} onClose={() => setAt(undefined)} />}
    </>
  );
}
