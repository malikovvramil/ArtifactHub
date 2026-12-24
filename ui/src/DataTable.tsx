import { useEffect, useRef, useState, type CSSProperties, type HTMLAttributes, type PointerEvent as ReactPointerEvent, type ReactNode, type TdHTMLAttributes, type ThHTMLAttributes } from "react";
import { useBack } from "./views/common";
import { Menu } from "./Menu";
import "./table.css";

// Every table of the app: columns are resized, fitted, moved and hidden here, and that is remembered.

export type Column<R> = {
  /** Stable name of the column; the layout is remembered by it. */
  id: string;
  /** Name in the column menu; the id when left out. */
  title?: string;
  /** Header content; the title when left out. */
  head?: ReactNode;
  /** Put on the header and every cell. Styles by position would break when columns move. */
  className?: string;
  cell: (row: R, index: number) => ReactNode;
  th?: ThHTMLAttributes<HTMLTableCellElement>;
  td?: (row: R, index: number) => TdHTMLAttributes<HTMLTableCellElement>;
};

const MIN = 32;
const MAX = 6000;

function read<T>(key: string, fallback: T): T {
  try {
    return (JSON.parse(localStorage.getItem(key) ?? "") as T) ?? fallback;
  } catch {
    return fallback;
  }
}

function write(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // A full store only means the layout is not remembered.
  }
}

/** The remembered order (which may name columns not on screen now) with every id of `ids` placed in it. */
export function arrange(ids: string[], order: string[]): string[] {
  const all = [...order];
  ids.forEach((id, i) => {
    if (!all.includes(id)) all.splice(i ? all.indexOf(ids[i - 1]) + 1 : 0, 0, id);
  });
  return all;
}

type Saved = { name: string; order: string[]; hidden: string[]; widths: Record<string, number> };

const load = (name: string): Saved => ({
  name,
  order: read(`order:${name}`, []),
  hidden: read(`columns:${name}`, []),
  widths: read(`widths:${name}`, {}),
});

/** A page takes this itself when it needs more than the table, such as its own list of columns. */
export function useLayout(name: string) {
  const [saved, setSaved] = useState(() => load(name));
  const current = saved.name === name ? saved : load(name);
  if (current !== saved) setSaved(current);

  const change = (next: (s: Saved) => Partial<Saved>) =>
    setSaved((s) => {
      const merged = { ...s, ...next(s) };
      write(`order:${merged.name}`, merged.order);
      write(`columns:${merged.name}`, merged.hidden);
      write(`widths:${merged.name}`, merged.widths);
      return merged;
    });

  return {
    order: current.order,
    hidden: current.hidden,
    widths: current.widths,
    toggle: (id: string, show: boolean) =>
      change((s) => ({ hidden: show ? s.hidden.filter((h) => h !== id) : [...new Set([...s.hidden, id])] })),
    showAll: () => change(() => ({ hidden: [] })),
    resize: (widths: Record<string, number>) => change((s) => ({ widths: { ...s.widths, ...widths } })),
    /** Puts `id` just before or after `target`. */
    move: (ids: string[], id: string, target: string, after: boolean) =>
      change((s) => {
        const order = arrange(ids, s.order).filter((c) => c !== id);
        order.splice(order.indexOf(target) + (after ? 1 : 0), 0, id);
        return { order };
      }),
    reset: () => change(() => ({ order: [], hidden: [], widths: {} })),
  };
}

export type Layout = ReturnType<typeof useLayout>;

/** A column of class "when" (times) takes a set width but is never narrower than its values. */
const whole = (className?: string) => className === "when";

const sized = (width?: number, className?: string): CSSProperties | undefined =>
  width ? { width, minWidth: width, maxWidth: whole(className) ? undefined : width } : undefined;

const join = (...names: (string | false | undefined)[]) => names.filter(Boolean).join(" ") || undefined;

type Props<R> = {
  columns: Column<R>[];
  rows: R[];
  /** Where the layout is remembered, unless the page passes its own `layout`. */
  name?: string;
  layout?: Layout;
  row?: (row: R, index: number) => HTMLAttributes<HTMLTableRowElement>;
  rowKey?: (row: R, index: number) => string | number;
  className?: string;
};

type Clicked = { x: number; y: number; id: string };

/** Goes with an open menu, so Esc and Back close it and not the viewer around the table. */
export function Layer({ onClose }: { onClose: () => void }) {
  useBack(onClose);
  return null;
}

export function DataTable<R>({ columns, rows, name = "", layout: given, row, rowKey, className }: Props<R>) {
  const own = useLayout(name);
  const layout = given ?? own;
  const table = useRef<HTMLTableElement>(null);
  const [menu, setMenu] = useState<Clicked>();
  const [drop, setDrop] = useState<{ id: string; after: boolean }>();
  // The click that ends a drag must not also sort.
  const dragged = useRef(false);
  const stop = useRef<() => void>(undefined);

  const ids = columns.map((c) => c.id);
  const byId = new Map(columns.map((c) => [c.id, c]));
  const present = arrange(ids, layout.order).filter((id) => byId.has(id));
  const shown = present.filter((id) => !layout.hidden.includes(id)).map((id) => byId.get(id)!);
  const hidden = present.filter((id) => layout.hidden.includes(id));
  const title = (id: string) => byId.get(id)?.title ?? id;
  // The last column takes the room that sized columns leave, so they keep their width.
  const filler = hidden.length > 0 || shown.some((c) => layout.widths[c.id]);

  const fit = (wanted: string[]) => {
    const element = table.current;
    if (!element?.tHead) return;
    // Without any limit each column is as wide as its longest value; read that, all before painting.
    element.classList.add("measuring");
    const widths: Record<string, number> = {};
    for (const th of element.tHead.rows[0].cells) {
      const id = th.dataset.col;
      if (id !== undefined && wanted.includes(id)) widths[id] = Math.min(MAX, Math.ceil(th.getBoundingClientRect().width) + 1);
    }
    element.classList.remove("measuring");
    layout.resize(widths);
  };
  /** Follows the pointer until it is let go, wherever it goes. */
  const follow = (move: (e: PointerEvent) => void, done: () => void) => {
    stop.current?.();
    const end = () => {
      stop.current?.();
      done();
    };
    stop.current = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", end);
      window.removeEventListener("pointercancel", end);
      stop.current = undefined;
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", end);
    window.addEventListener("pointercancel", end);
  };
  useEffect(() => () => stop.current?.(), []);

  const resize = (id: string) => (e: ReactPointerEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation();
    const th = e.currentTarget.parentElement as HTMLTableCellElement;
    const from = e.clientX;
    const start = th.getBoundingClientRect().width;
    let width = Math.round(start);
    let moved = false;
    follow(
      (move) => {
        width = Math.max(MIN, Math.min(MAX, Math.round(start + move.clientX - from)));
        if (!moved) layout.resize({ [id]: width });
        moved = true;
        // Straight to the cells: rendering thousands of rows for every pixel would lag.
        for (const line of table.current?.rows ?? []) {
          const cell = line.cells[th.cellIndex];
          if (cell) Object.assign(cell.style, { width: `${width}px`, minWidth: `${width}px`, maxWidth: whole(th.dataset.kind) ? "" : `${width}px` });
        }
      },
      () => moved && layout.resize({ [id]: width }),
    );
  };

  const drag = (id: string) => (e: ReactPointerEvent<HTMLElement>) => {
    dragged.current = false;
    if (e.button !== 0) return;
    // Or dragging a header would select the text of the rows.
    e.preventDefault();
    const from = e.clientX;
    let to: { id: string; after: boolean } | undefined;
    follow(
      (move) => {
        if (!dragged.current && Math.abs(move.clientX - from) < 6) return;
        dragged.current = true;
        const th = document.elementFromPoint(move.clientX, move.clientY)?.closest<HTMLElement>("th[data-col]");
        const box = th && table.current?.contains(th) ? th.getBoundingClientRect() : undefined;
        to = box && th!.dataset.col !== id ? { id: th!.dataset.col!, after: move.clientX > box.left + box.width / 2 } : undefined;
        setDrop(to);
      },
      () => {
        setDrop(undefined);
        if (to) layout.move(ids, id, to.id, to.after);
      },
    );
  };

  return (
    <>
      <table ref={table} className={className}>
        <thead>
          <tr>
            {shown.map((c) => (
              <th key={c.id} {...c.th} data-col={c.id} data-kind={c.className} style={sized(layout.widths[c.id], c.className)}
                className={join(c.className, drop?.id === c.id && (drop.after ? "drop-after" : "drop-before"))}
                onPointerDown={drag(c.id)}
                onClickCapture={(e) => {
                  // detail is 0 for a key press, which never ends a drag.
                  if (!dragged.current || e.detail === 0) return;
                  dragged.current = false;
                  e.stopPropagation();
                  e.preventDefault();
                }}
                onContextMenu={(e) => {
                  e.preventDefault();
                  setMenu({ x: e.clientX, y: e.clientY, id: c.id });
                }}>
                {c.head ?? title(c.id)}
                <span className="resizer" title="Drag to resize, double-click to fit" onPointerDown={resize(c.id)}
                  onDoubleClick={(e) => { e.stopPropagation(); fit([c.id]); }} onClick={(e) => e.stopPropagation()} />
              </th>
            ))}
            {filler && (
              <th className="fill">
                {hidden.length > 0 && (
                  <button className="head" title={hidden.map(title).join(", ")} onClick={layout.showAll}>+{hidden.length} hidden</button>
                )}
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={rowKey ? rowKey(r, i) : i} {...row?.(r, i)}>
              {shown.map((c) => {
                const props = c.td?.(r, i);
                return (
                  <td key={c.id} {...props} className={join(c.className, props?.className)}
                    style={{ ...props?.style, ...sized(layout.widths[c.id], c.className) }}>
                    {c.cell(r, i)}
                  </td>
                );
              })}
              {filler && <td className="fill" />}
            </tr>
          ))}
        </tbody>
      </table>
      {menu && (
        <>
          <Layer onClose={() => setMenu(undefined)} />
          <Menu key={`${menu.x},${menu.y}`} x={menu.x} y={menu.y} label={title(menu.id)} onClose={() => setMenu(undefined)} items={[
            { label: "Fit", items: [
              { label: "This column", run: () => fit([menu.id]) },
              { label: "All columns", run: () => fit(shown.map((c) => c.id)) },
            ] },
            shown.length > 1 && { label: "Hide this column", run: () => layout.toggle(menu.id, false) },
            { label: "Show column", items: [
              ...hidden.map((id) => ({ label: title(id), run: () => layout.toggle(id, true) })),
              hidden.length > 1 && "-",
              hidden.length > 1 && { label: "Show all columns", run: layout.showAll },
            ] },
            { label: "Reset columns", run: layout.reset },
          ]} />
        </>
      )}
    </>
  );
}
