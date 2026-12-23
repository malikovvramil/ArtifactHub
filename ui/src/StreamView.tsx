import { useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api, type Followed, type Stream } from "./api";
import { DecodeValue } from "./context";
import { dump } from "./FileView";
import { CopyButton, useBack, useLoad, Waiting } from "./views/common";

// One conversation of the capture, like Wireshark's "Follow stream". The bytes come from a capture,
// so they are only ever rendered as text, and nothing here writes them to disk.

const BLOCK = 4000;
const HEX_BLOCK = 4096;
const FOUND_LIMIT = 5000;

/** The ways the conversation behind a row can be followed, as [button text, what]. */
export function follows(row: Record<string, string | null>): [string, Followed][] {
  const found = /^(tcp|udp)\.stream == (\d+)$/.exec(row.WiresharkFilter ?? "");
  if (!found) return [];
  const protocol = found[1] as "tcp" | "udp";
  const number = Number(found[2]);
  const list: [string, Followed][] = [[`Follow ${protocol.toUpperCase()} stream`, { protocol, number }]];
  // A row of the HTTP table, or a file that came over HTTP.
  const web = "Method" in row || /^http/i.test(row.Via ?? "");
  if (protocol === "tcp" && web) list.push(["Follow HTTP stream", { protocol: "http", number }]);
  return list;
}

const digit = (code: number) => (code <= 57 ? code - 48 : (code | 32) - 87);

function bytesOf(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = (digit(hex.charCodeAt(2 * i)) << 4) | digit(hex.charCodeAt(2 * i + 1));
  return out;
}

/** UTF-16LE, as Windows shells write: every second byte of the beginning is zero. */
function wide(bytes: Uint8Array): boolean {
  const length = Math.min(bytes.length, 4096) & ~1;
  if (length < 4) return false;
  let pairs = 0;
  for (let i = 0; i < length; i += 2) if (bytes[i] !== 0 && bytes[i + 1] === 0) pairs++;
  return pairs > length * 0.35;
}

function textOf(bytes: Uint8Array): string {
  return new TextDecoder(wide(bytes) ? "utf-16le" : "utf-8")
    .decode(bytes)
    .replace(/\r\n/g, "\n")
    // Control characters, and the ones that reorder what is shown.
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069\ufffd]/g, ".");
}

/** Pieces small enough to lay out only when they come into view. */
function blocksOf(text: string): string[] {
  const out = [];
  for (let at = 0; at < text.length; ) {
    let end = Math.min(at + BLOCK, text.length);
    const line = text.lastIndexOf("\n", end - 1);
    if (end < text.length && line > at + BLOCK / 4) end = line + 1;
    out.push(text.slice(at, end));
    at = end;
  }
  return out;
}

type Part = { server: boolean; text: string; blocks: string[] };
type View = "Text" | "Hex";

function partsOf(stream: Stream, view: View): Part[] {
  // Offsets count each side's own bytes.
  const offsets = [0, 0];
  return stream.chunks.map((chunk) => {
    const bytes = bytesOf(chunk.hex);
    if (view === "Text") {
      const text = textOf(bytes);
      return { server: chunk.server, text, blocks: blocksOf(text) };
    }
    const side = Number(chunk.server);
    const blocks = [];
    for (let at = 0; at < bytes.length; at += HEX_BLOCK) {
      blocks.push(dump(bytes.subarray(at, at + HEX_BLOCK), offsets[side] + at) + "\n");
    }
    offsets[side] += bytes.length;
    return { server: chunk.server, text: blocks.join(""), blocks };
  });
}

type Found = { part: number; at: number; length: number };

function find(parts: Part[], wanted: string): Found[] {
  const found: Found[] = [];
  if (!wanted) return found;
  const pattern = new RegExp(wanted.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
  for (let part = 0; part < parts.length; part++) {
    for (const match of parts[part].text.matchAll(pattern)) {
      found.push({ part, at: match.index, length: match[0].length });
      if (found.length >= FOUND_LIMIT) return found;
    }
  }
  return found;
}

/** As much as the decoder page can show at once. */
const DECODABLE = 32768;

/** A message's content as hex: the body of an HTTP message, else all of it. */
function bodyHex(hex: string): string {
  const bytes = bytesOf(hex.slice(0, 16));
  const web = /^(GET |POST |PUT |HTTP\/)/.test(String.fromCharCode(...bytes));
  let at = web ? hex.indexOf("0d0a0d0a") : -1;
  while (at > 0 && at % 2) at = hex.indexOf("0d0a0d0a", at + 1);
  return at >= 0 && at + 8 < hex.length ? hex.slice(at + 8) : hex;
}

export function StreamView({ what, onClose }: { what: Followed; onClose: () => void }) {
  const decode = useContext(DecodeValue);
  const dialog = useRef<HTMLDialogElement>(null);
  const marked = useRef<HTMLElement>(null);
  const box = useRef<HTMLInputElement>(null);
  const { data, error } = useLoad(() => api.pcapFollow(what.protocol, what.number), `${what.protocol} ${what.number}`);
  const [view, setView] = useState<View>("Text");
  const [wanted, setWanted] = useState("");
  const [current, setCurrent] = useState(0);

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

  const parts = useMemo(() => (data ? partsOf(data, view) : []), [data, view]);
  const found = useMemo(() => find(parts, wanted), [parts, wanted]);
  const match = found.length ? found[current % found.length] : undefined;
  useEffect(() => marked.current?.scrollIntoView({ block: "center" }), [found, current]);
  const step = (by: number) => found.length && setCurrent((c) => (c + by + found.length) % found.length);

  const sent = (server: boolean) => (data?.chunks ?? []).reduce((n, c) => n + (c.server === server ? c.hex.length / 2 : 0), 0);
  const name = `${what.protocol.toUpperCase()} stream ${what.number}`;
  const filter = `${what.protocol === "udp" ? "udp" : "tcp"}.stream == ${what.number}`;

  /** A block, with the current match marked when it starts in it. */
  const block = (text: string, part: number, start: number) => {
    const inside = match && match.part === part && match.at >= start && match.at < start + text.length;
    if (!inside) return text;
    const at = match.at - start;
    return <>{text.slice(0, at)}<mark ref={marked}>{text.slice(at, at + match.length)}</mark>{text.slice(at + match.length)}</>;
  };

  return (
    <dialog ref={dialog} className="viewer" aria-label={name}
      onCancel={(e) => { e.preventDefault(); onClose(); }}>
      <div className="viewer-head">
        <div>
          <h2>{name}</h2>
          {data && (
            <p>
              <span className="from-client">{data.client} sent {sent(false).toLocaleString()} bytes</span>
              {" · "}
              <span className="from-server">{data.server} sent {sent(true).toLocaleString()} bytes</span>
            </p>
          )}
          {what.protocol === "http" && <p>Bodies are shown joined and decompressed.</p>}
        </div>
        <div className="row">
          <CopyButton label="Copy Wireshark filter" text={filter} />
          <button onClick={onClose}>Close</button>
        </div>
      </div>
      {!data ? <Waiting error={error} /> : (
        <>
          <div className="viewer-bar">
            {(["Text", "Hex"] as const).map((v) => (
              <button key={v} className={v === view ? "selected" : undefined} aria-pressed={v === view}
                onClick={() => { setView(v); setCurrent(0); }}>{v}</button>
            ))}
            <form onSubmit={(e) => { e.preventDefault(); step(1); }}>
              <input ref={box} className="view-search" aria-label="Find in this stream" placeholder="Find in this stream" value={wanted}
                onChange={(e) => { setWanted(e.target.value); setCurrent(0); }}
                onKeyDown={(e) => { if (e.key === "Enter" && e.shiftKey) { e.preventDefault(); step(-1); } }} />
              <button type="button" disabled={!found.length} onClick={() => step(-1)}>Previous</button>
              <button disabled={!found.length}>Next</button>
            </form>
            {wanted && (
              <span role="status">
                {found.length ? `${(current % found.length) + 1} of ${found.length.toLocaleString()}${found.length === FOUND_LIMIT ? "+" : ""}` : "Not found"}
              </span>
            )}
            <CopyButton label="Copy all" disabled={!parts.length} text={parts.map((p) => p.text).join(view === "Text" ? "\n" : "")} />
          </div>
          {data.truncated && <p className="viewer-bar bad">Only the beginning of this stream is shown.</p>}
          {parts.length === 0 && <p className="note">Nothing was sent in this stream.</p>}
          <div className="viewer-content stream" tabIndex={0}>
            {parts.map((p, i) => {
              let start = 0;
              return (
                <div key={i} className={p.server ? "from-server" : "from-client"}>
                  <button className="to-decoder" title="Open this message's bytes (of HTTP, its body) on the Decode page, for XOR, Base64 and the like"
                    onClick={() => { onClose(); decode(bodyHex(data.chunks[i].hex).slice(0, DECODABLE * 2)); }}>
                    Decode
                  </button>
                  {p.blocks.map((text, b) => {
                    const at = start;
                    start += text.length;
                    return <div key={b}>{block(text, i, at)}</div>;
                  })}
                </div>
              );
            })}
          </div>
        </>
      )}
    </dialog>
  );
}
