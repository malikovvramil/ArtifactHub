import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { api, type FileInfo } from "./api";
import { tip } from "./DataView";

// Everything shown here comes from evidence: it is only ever rendered as text, or as an <img> from a blob.

const HEX_PAGE = 16 * 1024;
const IMAGE_LIMIT = 30 * 1024 * 1024;
const ROWS = 100;

type View = "Text" | "Hex" | "Image" | "SQLite";
const FIRST: Record<FileInfo["kind"], View> = { text: "Text", image: "Image", sqlite: "SQLite", binary: "Hex" };

/** Ask the backend once per change of `key`; an answer that arrives late is dropped. */
function useLoad<T>(load: () => Promise<T>, key: string) {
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

const Waiting = ({ error }: { error?: string }) =>
  error ? <p className="error" role="alert">{error}</p> : <p className="note" role="status">Loading…</p>;

function TextView({ path }: { path: string }) {
  const { data, error } = useLoad(() => api.fileText(path), path);
  if (!data) return <Waiting error={error} />;
  return (
    <>
      {data.truncated && <p className="viewer-bar">Only the beginning of the file is shown. Use Hex or Save a copy for the rest.</p>}
      {data.text ? <pre className="viewer-content wrapped" tabIndex={0}>{data.text}</pre> : <p className="note">No text to show.</p>}
    </>
  );
}

function dump(bytes: Uint8Array, start: number): string {
  const lines = [];
  for (let at = 0; at < bytes.length; at += 16) {
    let hex = "";
    let text = "";
    for (let i = 0; i < 16; i++) {
      const byte = bytes[at + i];
      hex += byte === undefined ? "   " : byte.toString(16).padStart(2, "0") + " ";
      if (i === 7) hex += " ";
      if (byte !== undefined) text += byte >= 32 && byte < 127 ? String.fromCharCode(byte) : ".";
    }
    lines.push(`${(start + at).toString(16).padStart(8, "0")}  ${hex} ${text}`);
  }
  return lines.join("\n");
}

type HexProps = { path: string; size: number; start: number; setStart: (n: number) => void };

function HexView({ path, size, start, setStart }: HexProps) {
  const [wanted, setWanted] = useState("");
  const { data, error } = useLoad(
    async () => (size ? dump(new Uint8Array(await api.fileBytes(path, start, Math.min(HEX_PAGE, size - start))), start) : ""),
    `${path} ${start}`,
  );
  const last = Math.floor(Math.max(0, size - 1) / HEX_PAGE) * HEX_PAGE;
  const typed = wanted.trim();
  const offset = /^(0x[0-9a-f]+|\d+)$/i.test(typed) && Number(typed) < size ? Number(typed) : null;
  const hex = (n: number) => "0x" + n.toString(16).toUpperCase();

  return (
    <>
      <div className="viewer-bar">
        <button disabled={start === 0} onClick={() => setStart(0)}>First</button>
        <button disabled={start === 0} onClick={() => setStart(Math.max(0, start - HEX_PAGE))}>Previous</button>
        <button disabled={start + HEX_PAGE >= size} onClick={() => setStart(start + HEX_PAGE)}>Next</button>
        <button disabled={start + HEX_PAGE >= size} onClick={() => setStart(last)}>Last</button>
        <span>{size === 0 ? "Empty file" : `Bytes ${hex(start)}–${hex(Math.min(start + HEX_PAGE, size) - 1)} of ${hex(size)}`}</span>
        <form onSubmit={(e) => { e.preventDefault(); if (offset !== null) setStart(offset - (offset % 16)); }}>
          <input aria-label="Offset" placeholder="Offset: 4096 or 0x1000" value={wanted}
            aria-invalid={typed !== "" && offset === null} onChange={(e) => setWanted(e.target.value)} />
          <button disabled={offset === null}>Go</button>
        </form>
      </div>
      {data === undefined ? <Waiting error={error} /> : <pre key={start} className="viewer-content" tabIndex={0}>{data}</pre>}
    </>
  );
}

function ImageView({ path, info }: { path: string; info: FileInfo }) {
  const [source, setSource] = useState("");
  const [pixels, setPixels] = useState("");
  const [error, setError] = useState("");
  const large = info.size > IMAGE_LIMIT;

  useEffect(() => {
    if (large) return;
    let current = true;
    let url = "";
    api.fileBytes(path, 0, info.size).then(
      (bytes) => {
        if (!current) return;
        url = URL.createObjectURL(new Blob([bytes], { type: info.mime }));
        setSource(url);
      },
      (e) => current && setError(String(e)),
    );
    return () => {
      current = false;
      if (url) URL.revokeObjectURL(url);
    };
  }, [path]);

  if (large) return <p className="note">Images over 30 MB are not shown. Use Hex or Save a copy.</p>;
  if (error || !source) return <Waiting error={error} />;
  return (
    <>
      <p className="viewer-bar">{pixels ? `${pixels} pixels` : "Reading the picture…"}</p>
      <div className="picture">
        <img src={source} alt={info.name}
          onLoad={(e) => setPixels(`${e.currentTarget.naturalWidth} × ${e.currentTarget.naturalHeight}`)}
          onError={() => setError("This could not be displayed as an image. It may be damaged; try Hex.")} />
      </div>
    </>
  );
}

type RowsProps = { path: string; table: string; count: number; offset: number; setOffset: (n: number) => void };

function TableRows({ path, table, count, offset, setOffset }: RowsProps) {
  const { data, error } = useLoad(() => api.sqliteRows(path, table, offset, ROWS), `${path} ${offset} ${table}`);
  const [selected, setSelected] = useState<number>();
  const row = selected === undefined ? undefined : data?.rows[selected];

  return (
    <div className="main">
      <div className="body">
        <div className="grid">
          {!data ? <Waiting error={error} /> : (
            <table>
              <thead><tr>{data.columns.map((c, i) => <th key={i}>{c}</th>)}</tr></thead>
              <tbody>
                {data.rows.map((cells, r) => (
                  <tr key={r} className={selected === r ? "selected" : undefined} tabIndex={0}
                    onClick={() => setSelected(r)} onKeyDown={(e) => e.key === "Enter" && setSelected(r)}>
                    {cells.map((cell, i) => <td key={i} title={tip(cell)}>{cell}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {data && data.rows.length === 0 && <p className="note">No rows.</p>}
        </div>
        {data && row && (
          <aside>
            <button onClick={() => setSelected(undefined)}>Close row</button>
            <dl>
              {data.columns.map((name, i) => row[i] !== null && (
                <div key={i}>
                  <dt>{name}</dt>
                  <dd className="long">{row[i]}</dd>
                  <div className="row actions">
                    <button onClick={() => navigator.clipboard.writeText(row[i] ?? "")}>Copy</button>
                  </div>
                </div>
              ))}
            </dl>
          </aside>
        )}
      </div>
      <div className="pager">
        <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - ROWS))}>Previous</button>
        <span>{count === 0 ? "0 rows" : `${offset + 1}–${Math.min(offset + ROWS, count)} of ${count.toLocaleString()}`}</span>
        <button disabled={offset + ROWS >= count} onClick={() => setOffset(offset + ROWS)}>Next</button>
      </div>
    </div>
  );
}

function SqliteView({ path }: { path: string }) {
  const { data, error } = useLoad(() => api.sqliteTables(path), path);
  const [chosen, setChosen] = useState<string>();
  const [offset, setOffset] = useState(0);
  if (!data) return <Waiting error={error} />;
  if (data.length === 0) return <p className="note">The database has no tables.</p>;
  // Open on the first table that holds something.
  const [table, count] = data.find(([t]) => t === chosen) ?? data.find(([, n]) => n > 0) ?? data[0];

  return (
    <div className="split">
      <nav className="list" aria-label="Tables">
        {data.map(([name, rows]) => (
          <button key={name} title={name} className={name === table ? "selected" : undefined}
            onClick={() => { setChosen(name); setOffset(0); }}>
            <span>{name}</span><span>{rows.toLocaleString()}</span>
          </button>
        ))}
      </nav>
      <TableRows key={table} path={path} table={table} count={count} offset={offset} setOffset={setOffset} />
    </div>
  );
}

// What the content is, and the extensions that go with it.
const FORMATS: Record<string, [string, string]> = {
  "image/png": ["PNG image", "png"],
  "image/jpeg": ["JPEG image", "jpg jpeg jfif"],
  "image/gif": ["GIF image", "gif"],
  "image/bmp": ["BMP image", "bmp dib"],
  "image/webp": ["WebP image", "webp"],
  "image/x-icon": ["Icon", "ico"],
  "application/pdf": ["PDF document", "pdf"],
  "application/zip": ["ZIP archive (also DOCX, XLSX, JAR)", "zip docx xlsx pptx jar apk odt ods odp xpi nupkg crx epub"],
  "application/x-7z-compressed": ["7-Zip archive", "7z"],
  "application/vnd.rar": ["RAR archive", "rar"],
  "application/x-ole-storage": ["Old Office or Windows compound file", "doc xls ppt msg msi msp db automaticdestinations-ms"],
  "application/x-msdownload": ["Windows program or library", "exe dll sys scr ocx cpl com efi mui drv ax pyd node"],
};

/** The content type in words, and whether the file name claims something else. */
function formatOf(name: string, mime: string) {
  const format = FORMATS[mime];
  if (!format) return null;
  const extension = name.includes(".") ? name.slice(name.lastIndexOf(".") + 1).toLowerCase() : "";
  return { label: format[0], mismatch: extension !== "" && !format[1].split(" ").includes(extension) };
}

const sizeText = (bytes: number) => {
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = -1;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return unit < 0 ? `${bytes} bytes` : `${value.toFixed(1)} ${units[unit]} (${bytes.toLocaleString()} bytes)`;
};

/** One file over the current screen; the screen underneath is left as it was. */
export function FileView({ path, onClose }: { path: string; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const { data: info, error } = useLoad(() => api.fileInfo(path), path);
  const [chosen, setChosen] = useState<View>();
  const [start, setStart] = useState(0);
  const [saved, setSaved] = useState<{ text: string; failed?: boolean }>();
  const [saving, setSaving] = useState(false);

  // A modal dialog keeps focus inside and gives it back on close.
  useLayoutEffect(() => {
    const node = dialog.current!;
    node.showModal();
    return () => node.close();
  }, []);

  // Caught before the screen underneath sees them, so Esc and Back only close the viewer.
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape" || (e.altKey && e.key === "ArrowLeft")) {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      } else if (e.ctrlKey && e.key.toLowerCase() === "f") {
        e.stopPropagation();
      }
    };
    const mouse = (e: MouseEvent) => {
      if (e.button !== 3) return;
      e.preventDefault();
      e.stopPropagation();
      onClose();
    };
    window.addEventListener("keydown", key, true);
    window.addEventListener("mouseup", mouse, true);
    return () => {
      window.removeEventListener("keydown", key, true);
      window.removeEventListener("mouseup", mouse, true);
    };
  }, [onClose]);

  const save = () => {
    setSaving(true);
    setSaved(undefined);
    api.saveCopy(path).then(
      (where) => {
        setSaved({ text: `Copy saved to ${where}` });
        setSaving(false);
      },
      (e) => {
        setSaved({ text: String(e), failed: true });
        setSaving(false);
      },
    );
  };

  const name = info?.name ?? path.replace(/^case:/i, "").split(/[\\/]/).pop();
  const views: View[] = ["Text", "Hex", ...(info?.kind === "image" ? (["Image"] as const) : []), ...(info?.kind === "sqlite" ? (["SQLite"] as const) : [])];
  const view = info && (chosen ?? FIRST[info.kind]);

  return (
    <dialog ref={dialog} className="viewer" aria-label={`File ${name}`} onCancel={(e) => { e.preventDefault(); onClose(); }}>
      <div className="viewer-head">
        <div>
          <h2>{name}</h2>
          <p>{info?.path ?? path}</p>
          {info && (
            <p>
              {sizeText(info.size)} ·{" "}
              {info.md5_ok === true && "MD5 matches the image"}
              {info.md5_ok === false && <strong className="bad">MD5 does not match the image</strong>}
              {info.md5_ok === null && "MD5 not checked"}
              {formatOf(info.name, info.mime) && ` · ${formatOf(info.name, info.mime)!.label}`}
              {formatOf(info.name, info.mime)?.mismatch && <strong className="bad"> · the file extension does not match the content</strong>}
            </p>
          )}
        </div>
        <div className="row">
          <button disabled={!info || saving} onClick={save}>{saving ? "Saving…" : "Save a copy"}</button>
          <button onClick={onClose}>Close</button>
        </div>
      </div>
      {saved && <p className={saved.failed ? "error" : "viewer-bar"} role="status">{saved.text}</p>}
      {!info || !view ? <Waiting error={error} /> : (
        <>
          <div className="viewer-bar">
            {views.map((v) => (
              <button key={v} className={v === view ? "selected" : undefined} aria-pressed={v === view} onClick={() => setChosen(v)}>{v}</button>
            ))}
          </div>
          {view === "Text" && <TextView path={path} />}
          {view === "Hex" && <HexView path={path} size={info.size} start={start} setStart={setStart} />}
          {view === "Image" && <ImageView path={path} info={info} />}
          {view === "SQLite" && <SqliteView path={path} />}
        </>
      )}
    </dialog>
  );
}
