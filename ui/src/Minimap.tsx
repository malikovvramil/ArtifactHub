import { useEffect, useRef, useState, type PointerEvent, type RefObject } from "react";
import type { Strip } from "./api";
import "./minimap.css";

// The whole filtered list as a narrow strip beside the table, like Wireshark's scrollbar map:
// each line of it takes the colour of the most telling row among those it stands for, and a
// click goes there. Rows that have no colour leave it empty.

/** Rarest first: one deletion among a thousand file changes must still show. */
const ORDER = ["tl-delete", "tl-persist", "tl-logon", "tl-exec", "tl-network", "tl-web", "tl-file"];
/** Lines the strip is cut into; it is stretched to the height of the table. */
export const SLICES = 600;

type Props = {
  /** Asks for the strip again when this changes: the filter, the sort, a reload. */
  asked: string;
  load: () => Promise<Strip>;
  colour: (row: Record<string, string>) => string | undefined;
  /** The scrolling box around the table. */
  grid: RefObject<HTMLDivElement | null>;
  offset: number;
  total: number;
  title?: string;
  /** Show the row with this number, counted from 0 over the whole list. */
  onJump: (index: number) => void;
};

export function Minimap({ asked, load, colour, grid, offset, total, title, onJump }: Props) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [strip, setStrip] = useState<Strip>();
  const [seen, setSeen] = useState({ first: 0, count: 0 });

  useEffect(() => {
    let current = true;
    const timer = setTimeout(() => load().then((s) => current && setStrip(s), () => current && setStrip(undefined)), 250);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [asked]);

  useEffect(() => {
    const context = canvas.current?.getContext("2d");
    if (!context || !canvas.current) return;
    context.clearRect(0, 0, canvas.current.width, SLICES);
    if (!strip || !strip[0]) return;
    const [rows, cells] = strip;
    const best = new Map<number, number>();
    for (const [at, artifact, event_type, path] of cells) {
      const rank = ORDER.indexOf(colour({ artifact, event_type, path }) ?? "");
      if (rank >= 0 && rank < (best.get(at) ?? ORDER.length)) best.set(at, rank);
    }
    const style = getComputedStyle(canvas.current);
    // With fewer rows than lines, each row is several lines tall.
    const height = Math.max(1, Math.ceil(SLICES / rows));
    for (const [at, rank] of best) {
      context.fillStyle = style.getPropertyValue(`--map-${ORDER[rank].slice(3)}`);
      context.fillRect(0, at, canvas.current.width, height);
    }
  }, [strip, colour]);

  // Which rows of the page are on screen.
  useEffect(() => {
    const box = grid.current;
    if (!box) return;
    const look = () => {
      const line = box.querySelector("tbody tr");
      const height = line?.getBoundingClientRect().height;
      if (!height) return setSeen({ first: 0, count: 0 });
      const head = box.querySelector("thead")?.getBoundingClientRect().height ?? 0;
      setSeen({ first: Math.floor(box.scrollTop / height), count: Math.ceil((box.clientHeight - head) / height) });
    };
    look();
    box.addEventListener("scroll", look, { passive: true });
    const watch = new ResizeObserver(look);
    watch.observe(box);
    const table = box.querySelector("table");
    if (table) watch.observe(table);
    return () => {
      box.removeEventListener("scroll", look);
      watch.disconnect();
    };
  }, [grid, offset, total]);

  const go = (e: PointerEvent<HTMLDivElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    const share = Math.min(1, Math.max(0, (e.clientY - box.top) / box.height));
    onJump(Math.min(total - 1, Math.floor(share * total)));
  };

  if (total <= seen.count) return null;
  return (
    <div className="minimap" title={title} aria-hidden="true"
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        e.preventDefault();
        e.currentTarget.setPointerCapture(e.pointerId);
        go(e);
      }}
      onPointerMove={(e) => e.currentTarget.hasPointerCapture(e.pointerId) && go(e)}>
      <canvas ref={canvas} width={1} height={SLICES} />
      <span style={{ top: `${((offset + seen.first) / total) * 100}%`, height: `max(3px, ${(seen.count / total) * 100}%)` }} />
    </div>
  );
}
