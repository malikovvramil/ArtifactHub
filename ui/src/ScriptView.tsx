import { memo, useContext, useDeferredValue, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api } from "./api";
import { DecodeValue, type Viewed } from "./context";
import { MAX_CHARS } from "./decode";
import { CopyButton, useBack, useLoad, Waiting } from "./views/common";
import "./script.css";

// A script, or any other long value, at full size. It is evidence: shown as text only.

export const SCRIPTS = "powershell_scripts";

// Characters in one block; the browser lays out only the blocks near the screen.
const CHUNK = 8000;
const FOUND_LIMIT = 100_000;
// With more matches than this only the current one is marked.
const MARK_LIMIT = 3000;
// A script of hundreds of parts has to arrive whole, or what it locks away cannot be opened.
const DECODABLE = MAX_CHARS;

type Row = Record<string, string | null | undefined>;

function payloadData(value: string): Record<string, string> | undefined {
  if (!value.startsWith("{") || !value.includes('"ScriptBlockText"')) return;
  try {
    const data = JSON.parse(value)?.EventData?.Data;
    if (!Array.isArray(data)) return;
    return Object.fromEntries(data.map((d) => [String(d?.["@Name"]), typeof d?.["#text"] === "string" ? d["#text"] : ""]));
  } catch {
    return;
  }
}

/** The script inside an event's payload; any other value unchanged. */
export const readable = (value: string) => payloadData(value)?.ScriptBlockText ?? value;

/** The whole script a row belongs to: a row of the scripts table, or a 4104 event. */
export function scriptOf(row: Row): Viewed | undefined {
  const block = row.ScriptBlockId ?? (row.EventId === "4104" ? payloadData(row.Payload ?? "")?.ScriptBlockId : undefined);
  if (!block) return;
  return { title: `PowerShell script ${block}`, block, process: row.ProcessId ?? "", computer: row.Computer ?? "" };
}

/** [start, end) of each block, cut after a line break where one is near. */
function chunksOf(text: string): [number, number][] {
  const chunks: [number, number][] = [];
  for (let at = 0; at < text.length; ) {
    let end = Math.min(at + CHUNK, text.length);
    if (end < text.length) {
      const line = text.lastIndexOf("\n", end - 1);
      if (line > at) end = line + 1;
      else if (text.charCodeAt(end - 1) >= 0xd800 && text.charCodeAt(end - 1) < 0xdc00) end--;
    }
    chunks.push([at, end]);
    at = end;
  }
  return chunks;
}

/** Where the words start, ignoring case. */
function find(text: string, wanted: string): number[] {
  if (!wanted) return [];
  const pattern = new RegExp(wanted.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
  const found: number[] = [];
  for (let m = pattern.exec(text); m && found.length < FOUND_LIMIT; m = pattern.exec(text)) found.push(m.index);
  return found;
}

const NONE: number[] = [];

type ChunkProps = { text: string; start: number; end: number; marks: number[]; length: number; current: number };

const Chunk = memo(function Chunk({ text, start, end, marks, length, current }: ChunkProps) {
  const parts: React.ReactNode[] = [];
  let at = start;
  for (const m of marks) {
    const from = Math.max(m, at);
    const to = Math.min(m + length, end);
    if (to <= from) continue;
    parts.push(text.slice(at, from), <mark key={m} className={m === current ? "current" : undefined}>{text.slice(from, to)}</mark>);
    at = to;
  }
  parts.push(text.slice(at, end));
  let lines = 1;
  for (let i = text.indexOf("\n", start); i >= 0 && i < end; i = text.indexOf("\n", i + 1)) lines++;
  const height = Math.max(lines, Math.ceil((end - start) / 150)) * 17;
  return <div className="chunk" style={{ containIntrinsicSize: `auto ${height}px` }}>{parts}</div>;
});

export function ScriptView({ what, onClose }: { what: Viewed; onClose: () => void }) {
  const decode = useContext(DecodeValue);
  const dialog = useRef<HTMLDialogElement>(null);
  const box = useRef<HTMLInputElement>(null);
  const content = useRef<HTMLDivElement>(null);
  const { data: text, error } = useLoad(
    () => ("text" in what ? Promise.resolve(what.text) : api.scriptText(what.block, what.process, what.computer)),
    what.title,
  );
  const [wanted, setWanted] = useState("");
  const [current, setCurrent] = useState(0);
  const [wrap, setWrap] = useState(true);
  // Typing stays quick while a large text is searched.
  const words = useDeferredValue(wanted);

  useLayoutEffect(() => {
    const node = dialog.current!;
    node.showModal();
    return () => node.close();
  }, []);
  useBack(onClose, () => {
    box.current?.focus();
    box.current?.select();
    return !!box.current;
  });

  const chunks = useMemo(() => chunksOf(text ?? ""), [text]);
  const lines = useMemo(() => (text ? text.split("\n").length : 0), [text]);
  const found = useMemo(() => find(text ?? "", words), [text, words]);
  const index = found.length ? current % found.length : 0;
  const match = found.length ? found[index] : -1;
  const marks = useMemo(() => {
    if (found.length > MARK_LIMIT) return undefined;
    let first = 0;
    return chunks.map(([start, end]) => {
      while (first < found.length && found[first] + words.length <= start) first++;
      let last = first;
      while (last < found.length && found[last] < end) last++;
      return last > first ? found.slice(first, last) : NONE;
    });
  }, [chunks, found]);
  const only = useMemo(() => [match], [match]);

  useEffect(() => {
    if (match < 0) return;
    const show = () => content.current?.querySelector("mark.current")?.scrollIntoView({ block: "center", inline: "nearest" });
    show();
    // Blocks off screen only had an estimated height; look again once they are laid out.
    const frame = requestAnimationFrame(show);
    return () => cancelAnimationFrame(frame);
  }, [found, match, wrap]);

  const step = (by: number) => found.length && setCurrent((c) => (c + by + found.length) % found.length);
  const send = () => {
    const selected = window.getSelection()?.toString();
    decode((selected || text || "").slice(0, DECODABLE));
  };

  return (
    <dialog ref={dialog} className="viewer script" aria-label={what.title}
      onCancel={(e) => { e.preventDefault(); onClose(); }}>
      <div className="viewer-head">
        <div>
          <h2>{what.title}</h2>
          {text !== undefined && <p>{text.length.toLocaleString()} characters · {lines.toLocaleString()} lines</p>}
        </div>
        <div className="row">
          <button onClick={onClose}>Close</button>
        </div>
      </div>
      {text === undefined ? <Waiting error={error} /> : (
        <>
          <div className="viewer-bar">
            <form onSubmit={(e) => { e.preventDefault(); step(1); }}>
              <input ref={box} className="view-search" aria-label="Find in this text" placeholder="Find in this text" value={wanted}
                onChange={(e) => { setWanted(e.target.value); setCurrent(0); }}
                onKeyDown={(e) => { if (e.key === "Enter" && e.shiftKey) { e.preventDefault(); step(-1); } }} />
              <button type="button" disabled={!found.length} onClick={() => step(-1)}>Previous</button>
              <button disabled={!found.length}>Next</button>
            </form>
            {words && (
              <span role="status">
                {found.length ? `${index + 1} of ${found.length.toLocaleString()}${found.length === FOUND_LIMIT ? "+" : ""}` : "Not found"}
              </span>
            )}
            <label className="check"><input type="checkbox" checked={wrap} onChange={(e) => setWrap(e.target.checked)} />Wrap lines</label>
            <CopyButton label="Copy all" text={text} />
            <button onMouseDown={(e) => e.preventDefault()} onClick={send}
              title={`Sends the selected text, or all of it, to the Decode page; at most ${DECODABLE.toLocaleString()} characters`}>
              Send to Decode
            </button>
          </div>
          <div ref={content} className={wrap ? "viewer-content wrapped" : "viewer-content unwrapped"} tabIndex={0}>
            {chunks.map(([start, end], i) => (
              <Chunk key={start} text={text} start={start} end={end} length={words.length}
                marks={marks ? marks[i] : match >= 0 && match < end && match + words.length > start ? only : NONE}
                current={match >= 0 && match < end && match + words.length > start ? match : -1} />
            ))}
          </div>
        </>
      )}
    </dialog>
  );
}
