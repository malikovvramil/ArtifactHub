import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { api, type FileInfo } from "./api";
import { DataTable, type Column } from "./DataTable";
import { Hidden } from "./Hidden";
import { tip } from "./DataView";
import { TimeControl } from "./TimeControl";
import { SideList } from "./SideList";
import { ArchiveView } from "./views/Archive";
import { useBack, useLoad, Waiting } from "./views/common";
import { DetailsView } from "./views/Details";
import { DocumentView } from "./views/Document";
import { RegistryView } from "./views/Registry";
import { StringsView } from "./views/Strings";
import { TextView } from "./views/Text";

// Everything shown here comes from evidence: it is only ever rendered as text, or as an <img> from a blob.

const HEX_PAGE = 16 * 1024;
const IMAGE_LIMIT = 30 * 1024 * 1024;
const ROWS = 100;
// History, bookmarks, cookies, saved logins and messages of the usual programs.
const WANTED = ["urls", "moz_places", "cookies", "moz_cookies", "logins", "moz_logins", "messages", "message"];

type View = "Registry" | "SQLite" | "Image" | "Document" | "Archive" | "Text" | "Hex" | "Details" | "Strings";
// A dump from memory keeps the name and adds its own ending.
const OFFICE = /\.(docx|docm|xlsx|xlsm|pptx|pptm|odt|ods|odp)(\.(dat|vacb|img))?$/i;

/** The ways this file can be shown, and the one it opens in. */
function viewsOf(info: FileInfo): { views: View[]; first: View } {
  const zip = info.mime === "application/zip";
  const special: View[] = [];
  if (info.kind === "registry") special.push("Registry");
  if (info.kind === "sqlite") special.push("SQLite");
  if (info.kind === "image") special.push("Image");
  if (info.mime === "application/pdf" || (zip && OFFICE.test(info.name))) special.push("Document");
  if (zip || info.mime === "application/x-7z-compressed") special.push("Archive");
  // A document stored under another name still has its words.
  if (zip && !OFFICE.test(info.name)) special.push("Document");
  const first = info.kind === "text" ? "Text" : special[0] ?? "Hex";
  return { views: [...special, "Text", "Hex", "Details", "Strings"], first };
}

export function dump(bytes: Uint8Array, start: number): string {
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
          <input className="view-search" aria-label="Offset" placeholder="Offset: 4096 or 0x1000" value={wanted}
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
  const more = count < 0 ? data?.rows.length === ROWS : offset + ROWS < count;

  return (
    <div className="main">
      <div className="body">
        <div className="grid">
          {data?.error && <p className="error" role="alert">Reading stopped here: {data.error}</p>}
          {/* Column names can repeat or be empty, so a column is known by its position. */}
          {!data ? <Waiting error={error} /> : (
            <DataTable name={`file-rows:${data.columns.join(",").slice(0, 200)} ${data.columns.length}`} rows={data.rows}
              columns={data.columns.map((name, i): Column<(string | null)[]> => ({
                id: String(i), title: name || `Column ${i + 1}`, head: name,
                cell: (cells) => cells[i], td: (cells) => ({ title: tip(cells[i]) }),
              }))}
              row={(_, r) => ({
                className: selected === r ? "selected" : undefined, tabIndex: 0,
                onClick: () => setSelected(r), onKeyDown: (e) => e.key === "Enter" && setSelected(r),
              })} />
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
        <button disabled={offset === 0} onClick={() => { setSelected(undefined); setOffset(Math.max(0, offset - ROWS)); }}>Previous</button>
        <span>{count === 0 ? "0 rows" : count < 0 ? `From row ${offset + 1}; the total cannot be read` : `${offset + 1}–${Math.min(offset + ROWS, count)} of ${count.toLocaleString()}`}</span>
        <button disabled={!more} onClick={() => { setSelected(undefined); setOffset(offset + ROWS); }}>Next</button>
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
  // Open on a table an examiner is likely after, else on the largest.
  const filled = data.filter(([t, n]) => n !== 0 && !/^(sqlite_|meta$|android_metadata$)/.test(t));
  const [table, count] = data.find(([t]) => t === chosen)
    ?? WANTED.map((name) => filled.find(([t]) => t === name)).find(Boolean)
    ?? [...filled].sort((a, b) => b[1] - a[1])[0]
    ?? data[0];

  return (
    <div className="split">
      <SideList name="Database tables">
        {data.map(([name, rows]) => (
          <button key={name} title={name} className={name === table ? "selected" : undefined}
            onClick={() => { setChosen(name); setOffset(0); }}>
            <span>{name}</span><span>{rows < 0 ? "?" : rows.toLocaleString()}</span>
          </button>
        ))}
      </SideList>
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
  "application/zip": ["ZIP archive (also DOCX, XLSX, JAR)", "zip docx docm dotx xlsx xlsm xlsb xltx pptx pptm vsdx jar war apk odt ods odp xpi nupkg crx epub msix appx kmz whl"],
  "application/x-7z-compressed": ["7-Zip archive", "7z"],
  "application/vnd.rar": ["RAR archive", "rar"],
  "application/x-ole-storage": ["Old Office or Windows compound file", "doc xls ppt msg msi msp db automaticdestinations-ms"],
  "application/x-msdownload": ["Windows program or library", "exe dll sys scr ocx cpl com efi mui drv ax pyd node"],
};

/** The content type in words, and whether the file name claims something else. */
function formatOf(name: string, mime: string) {
  const format = FORMATS[mime];
  if (!format) return null;
  // A file dumped from memory has Volatility's ending after its own name; that is not a disguise.
  const own = name.replace(/^(file\.0x.*)\.(dat|vacb|img)$/i, "$1");
  const extension = own.includes(".") ? own.slice(own.lastIndexOf(".") + 1).toLowerCase() : "";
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

type Props = {
  path: string;
  onClose: () => void;
  /** For an archive entry: the archive and entry it came from. */
  from?: string;
};

/** One file over the current screen; the screen underneath is left as it was. */
export function FileView({ path, onClose, from }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const { data: info, error } = useLoad(() => api.fileInfo(path), path);
  const [chosen, setChosen] = useState<View>();
  // Views already looked at stay mounted, so their place and filters are kept.
  const [seen, setSeen] = useState<View[]>([]);
  const [start, setStart] = useState(0);
  const [saved, setSaved] = useState<{ text: string; failed?: boolean }>();
  const [saving, setSaving] = useState(false);
  const [part, setPart] = useState<string>();

  // A modal dialog keeps focus inside and gives it back on close.
  useLayoutEffect(() => {
    const node = dialog.current!;
    node.showModal();
    return () => node.close();
  }, []);

  // Esc and Back only close the innermost viewer; Ctrl+F goes to the box of the view on screen.
  useBack(onClose, () => {
    const box = dialog.current?.querySelector<HTMLInputElement>(".pane:not(.off) .view-search");
    box?.focus();
    box?.select();
    return !!box;
  });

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

  const name = info?.name ?? path.replace(/^case:/i, "").split(/[\\/]/).pop()!;
  const shown = info && viewsOf(info);
  const view = shown && (chosen ?? shown.first);
  const choose = (next: View) => {
    if (view) setSeen((s) => [...new Set([...s, view, next])]);
    setChosen(next);
  };

  const content = (v: View, info: FileInfo) => {
    switch (v) {
      case "Registry": return <RegistryView path={path} />;
      case "SQLite": return <SqliteView path={path} />;
      case "Image": return <ImageView path={path} info={info} />;
      case "Document": return <DocumentView path={path} />;
      case "Archive":
        return <ArchiveView path={path} name={from ?? info.name}
          viewer={(entry, origin, close) => <FileView key={entry} path={entry} from={origin} onClose={close} />} />;
      case "Text": return <TextView path={path} />;
      case "Hex": return <HexView path={path} size={info.size} start={start} setStart={setStart} />;
      case "Details": return <DetailsView path={path} />;
      case "Strings": return <StringsView path={path} />;
    }
  };

  return (
    <dialog ref={dialog} className="viewer" aria-label={`File ${name}`}
      onCancel={(e) => { if (e.target !== e.currentTarget) return; e.preventDefault(); onClose(); }}>
      <div className="viewer-head">
        <div>
          <h2>{name}</h2>
          <p>{from ?? info?.path ?? path}</p>
          {info && (
            <p>
              {sizeText(info.size)}
              {/* null: the image keeps no MD5 for this file, so there is nothing to compare with. */}
              {info.md5_ok === true && " · MD5 matches the image"}
              {info.md5_ok === false && <strong className="bad"> · MD5 does not match the image</strong>}
              {formatOf(info.name, info.mime) && ` · ${formatOf(info.name, info.mime)!.label}`}
              {formatOf(info.name, info.mime)?.mismatch && <strong className="bad"> · the file extension does not match the content</strong>}
            </p>
          )}
        </div>
        <div className="row">
          <button disabled={!info || saving} title="Set aside for the password-protected ZIP" onClick={() =>
            api.sampleAdd(path).then(() => setSaved({ text: "Added to Samples." }), (e) => setSaved({ text: String(e), failed: true }))}>
            Add to Samples
          </button>
          <button disabled={!info || saving} onClick={save}>{saving ? "Saving…" : "Save a copy"}</button>
          <button onClick={onClose}>{from ? "← Back" : "Close"}</button>
        </div>
      </div>
      {saved && <p className={saved.failed ? "error" : "viewer-bar"} role="status">{saved.text}</p>}
      {info && <Hidden path={path} onOpen={setPart} />}
      {part && <FileView key={part} path={part} from={`${from ?? name} › hidden part`} onClose={() => setPart(undefined)} />}
      {!info || !shown || !view ? <Waiting error={error} /> : (
        <>
          <div className="viewer-bar">
            {shown.views.map((v) => (
              <button key={v} className={v === view ? "selected" : undefined} aria-pressed={v === view} onClick={() => choose(v)}>{v}</button>
            ))}
            {/* The header's control is out of reach while this dialog is open. */}
            <span className="viewer-time"><TimeControl /></span>
          </div>
          <div className="stack">
            {shown.views.filter((v) => v === view || seen.includes(v)).map((v) => (
              <div key={v} className={v === view ? "pane" : "pane off"}>{content(v, info)}</div>
            ))}
          </div>
        </>
      )}
    </dialog>
  );
}
