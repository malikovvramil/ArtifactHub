import { useContext, useEffect, useMemo, useRef, useState } from "react";
import { api, type Condition, type Filter, type Group, type Rule } from "./api";
import { OpenFile } from "./context";
import { DataView } from "./DataView";
import { Fields } from "./Detail";
import { EMPTY } from "./FilterBar";
import { type MenuEntry } from "./Menu";
import { filePath } from "./trace";
import "./timeline.css";

const shift = (ts: string, minutes: number) =>
  new Date(Date.parse(ts.slice(0, 19).replace(" ", "T") + "Z") + minutes * 60000).toISOString().slice(0, 19).replace("T", " ");

// ---------- noise ----------
// Folders where Windows and browsers write all day. Only file-system and event-log rows are ever
// left out: programs run, web visits, downloads and the like always stay.
const BOTH = (items: Rule[]): Group => ({ any: false, items });
const EITHER = (items: Rule[]): Group => ({ any: true, items });
const test = (column: string, op: string) => (value: string): Condition => ({ column, op, value });
/** In folders a user can write to, these stay visible: something dropped there is not noise. */
const SPARED = "exe dll sys scr com cpl msi ps1 psm1 bat cmd vbs vbe js jse wsf hta lnk jar iso img zip rar 7z".split(" ")
  .map((e) => `.${e}`).concat(":Zone.Identifier");

type Part = { artifact: string; column: string; has: string[]; spare?: boolean };
const files = (has: string[], spare?: boolean): Part => ({ artifact: "MFTECmd", column: "description", has, spare });

const NOISE: { id: string; label: string; what: string; parts: Part[] }[] = [
  {
    id: "browser", label: "Browser profiles", what: "file changes in browser profile and cache folders (programs, scripts and INetCache stay)",
    parts: [files(["\\Google\\Chrome\\User Data\\", "\\Microsoft\\Edge\\User Data\\", "\\BraveSoftware\\", "\\Opera Software\\",
      "\\Mozilla\\Firefox\\Profiles\\", "\\Microsoft\\Windows\\WebCache\\"], true)],
  },
  {
    id: "store", label: "Store apps", what: "Store app files and Store app deployment events",
    parts: [
      files(["\\Program Files\\WindowsApps\\", "\\ProgramData\\Microsoft\\Windows\\AppRepository\\"]),
      files(["\\AppData\\Local\\Packages\\", "\\ProgramData\\Packages\\"], true),
      // In the timeline an event's path is its log channel.
      { artifact: "EvtxECmd", column: "path", has: ["AppXDeployment", "AppxPackaging", "Microsoft-Windows-Store/", "AppModel-Runtime", "AppReadiness", "StateRepository"] },
    ],
  },
  {
    id: "servicing", label: "Windows updates", what: "file changes in WinSxS, servicing, SoftwareDistribution, assembly, Microsoft.NET and DriverStore",
    parts: [files(["\\Windows\\WinSxS\\", "\\Windows\\servicing\\", "\\Windows\\SoftwareDistribution\\", "\\Windows\\assembly\\",
      "\\Windows\\Microsoft.NET\\", "\\Windows\\System32\\DriverStore\\"])],
  },
  {
    id: "logs", label: "Logs and indexing", what: "file changes in Windows log, SRUM, search index and Defender folders (programs and scripts stay)",
    parts: [files(["\\Windows\\Logs\\", "\\Windows\\System32\\winevt\\", "\\Windows\\System32\\LogFiles\\", "\\Windows\\System32\\sru\\",
      "\\ProgramData\\Microsoft\\Search\\", "\\ProgramData\\Microsoft\\Windows Defender\\"], true)],
  },
];

/** The rows a part leaves out, and its exact opposite: the rows that stay. */
const hidden = (p: Part) => BOTH([test("artifact", "is")(p.artifact), EITHER(p.has.map(test(p.column, "contains"))),
  ...(p.spare ? SPARED.map(test(p.column, "does not end with")) : [])]);
const kept = (p: Part) => EITHER([test("artifact", "is not")(p.artifact), BOTH(p.has.map(test(p.column, "does not contain"))),
  ...(p.spare ? SPARED.map(test(p.column, "ends with")) : [])]);

// Kept while the app runs, so a jump from another tab does not switch them off.
let lastNoise: string[] = [];

// ---------- row colours ----------
// Event numbers repeat between logs, so each one counts only in its own channel.
const EVENTS: [RegExp, Record<string, number[]>][] = [
  [/^security$/i, {
    logon: [4624, 4625, 4634, 4647, 4648, 4672, 4720, 4722, 4723, 4724, 4725, 4726, 4727, 4728, 4729, 4731, 4732, 4733,
      4738, 4740, 4756, 4757, 4767, 4768, 4769, 4771, 4776, 4778, 4779, 4781, 4798, 4799],
    exec: [4688, 4689], persist: [4697, 4698, 4699, 4700, 4702], delete: [1102, 4660],
  }],
  [/^system$/i, { persist: [7040, 7045], delete: [104] }],
  [/TaskScheduler\/Operational$/i, { persist: [106, 140, 141], exec: [100, 129, 200, 201] }],
  [/TerminalServices-LocalSessionManager/i, { logon: [21, 22, 23, 24, 25, 39, 40] }],
  [/TerminalServices-RemoteConnectionManager/i, { logon: [1149] }],
  [/PowerShell/i, { exec: [400, 403, 600, 800, 4103, 4104] }],
  [/Sysmon/i, { exec: [1, 5], network: [3, 22], file: [2, 11, 15], delete: [23, 26], persist: [19, 20, 21] }],
  [/WMI-Activity/i, { persist: [5861] }],
];

const TYPES: [string, RegExp][] = [
  ["exec", /^(Program executed|Program run |Process )/],
  ["delete", /^File deleted$/],
  ["file", /^(File created|File modified|Shimcache entry)/],
  ["web", /^(Web visit|Web search|Download)$/],
  ["network", /(conversation$|^(DNS query|HTTP request|TLS connection|File in traffic|Network |Credentials sent|TCP connection))/],
];

/** The class that tints a row by what happened; none for the rest (documents opened, mail, devices…). */
function kindClass(row: Record<string, string>): string | undefined {
  const event = /^Event (\d+)$/.exec(row.event_type);
  let kind: string | undefined;
  if (event) {
    const [, kinds] = EVENTS.find(([channel]) => channel.test(row.path)) ?? [];
    kind = Object.entries(kinds ?? {}).find(([, ids]) => ids.includes(Number(event[1])))?.[0];
  } else {
    kind = row.artifact === "WebCache" ? "web" : TYPES.find(([, type]) => type.test(row.event_type))?.[0];
  }
  return kind && `tl-${kind}`;
}

const LEGEND = [
  "Colours rows by the kind of event:",
  "green: program run",
  "blue: file created or changed",
  "purple: web",
  "teal: network",
  "yellow: logon or account",
  "orange: persistence (service, scheduled task)",
  "red: deletion or log cleared",
  "Other rows stay plain.",
].join("\n");

type Row = Record<string, string>;
type Picked = { row: Row; marked: Row[]; set: (f: Filter) => void; reload: () => void };

/** The value all rows share, or "" when they differ. */
const shared = (rows: Row[], column: string) => (rows.every((r) => r[column] === rows[0][column]) ? rows[0][column] : "");

export function Timeline({ initial, onError }: { initial?: Partial<Filter>; onError: (s: string) => void }) {
  const [picked, setPicked] = useState<Picked>();
  const [raw, setRaw] = useState<[string, string | null][]>([]);
  const [tag, setTag] = useState("");
  const [note, setNote] = useState("");
  // A field left alone keeps what each row already has.
  const [edited, setEdited] = useState({ tag: false, note: false });
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState("");
  const [colour, setColour] = useState(() => localStorage.getItem("colourRows") === "on");
  const openFile = useContext(OpenFile);
  const latest = useRef(0);
  // The table clears its selection whenever it loads again; after the panel's own buttons it stays.
  const stay = useRef(false);
  const [noise, setNoise] = useState(lastNoise);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const asked = useRef(new Set<string>());
  const on = NOISE.filter((n) => noise.includes(n.id));
  // A new list makes the table load again, so it changes only with the switches.
  const extra = useMemo(() => {
    const rules = NOISE.filter((n) => noise.includes(n.id)).flatMap((n) => n.parts.map(kept));
    return rules.length ? rules : undefined;
  }, [noise]);
  const toggle = (next: string[]) => setNoise((lastNoise = next));
  const keyOf = (list: typeof NOISE) => list.map((n) => n.id).join();
  /** How many events in the whole timeline these categories hide together. */
  const count = (list: typeof NOISE) => {
    const key = keyOf(list);
    if (!list.length || asked.current.has(key)) return;
    asked.current.add(key);
    api.page("events", { ...EMPTY, rule: EITHER(list.flatMap((n) => n.parts.map(hidden))) }, 0, 1).then(
      (p) => setCounts((c) => ({ ...c, [key]: p.total })),
      (e) => { asked.current.delete(key); onError(String(e)); },
    );
  };
  useEffect(() => count(on), [noise]);
  const number = (key: string) => (key in counts ? counts[key].toLocaleString() : "…");

  const select = (row: Row, set: Picked["set"], reload: Picked["reload"], marked: Row[]) => {
    const rows = marked.length ? marked : [row];
    const one = rows.length === 1 ? rows[0] : undefined;
    stay.current = false;
    setPicked({ row: one ?? row, marked: rows, set, reload });
    setTag(shared(rows, "tag"));
    setNote(shared(rows, "note"));
    setEdited({ tag: false, note: false });
    // The fields of the row picked before must not sit under this one, nor arrive late.
    const id = ++latest.current;
    setRaw([]);
    if (one) api.rawRow(Number(one.id)).then((r) => id === latest.current && setRaw(r), (e) => onError(String(e)));
  };

  const save = async () => {
    if (!picked) return;
    setSaving(true);
    try {
      for (const row of picked.marked)
        await api.setTag(Number(row.id), edited.tag ? tag : row.tag, edited.note ? note : row.note);
      // Several rows lose their marks on screen, so their panel closes with them.
      stay.current = picked.marked.length === 1;
      picked.reload();
    } catch (e) {
      onError(String(e));
    } finally {
      setSaving(false);
    }
  };

  const show = (f: Filter) => {
    stay.current = true;
    picked?.set(f);
  };
  const only = (column: string, op: string, value: string) =>
    show({ ...EMPTY, rule: { any: false, items: [{ column, op, value }] } });
  const around = (ts: string) => show({ ...EMPTY, from: shift(ts, -5), to: shift(ts, 5) });
  const deselect = () => {
    if (stay.current) stay.current = false;
    else setPicked(undefined);
  };

  const [exporting, setExporting] = useState(false);
  const report = () => {
    setExporting(true);
    setSaved("");
    api.report()
      .then(setSaved, (e) => onError(String(e)))
      .finally(() => setExporting(false));
  };
  const several = picked && picked.marked.length > 1 ? picked.marked : undefined;
  // The row's own path column is not shown in the table, so offer it here. An event's path is its
  // log channel, not a file.
  const open = picked && picked.row.artifact !== "EvtxECmd" ? filePath("path", picked.row.path) : null;
  const file = open?.split(/[\\/]/).pop();

  const viewItems: MenuEntry[] = [
    {
      label: "Colour rows",
      checked: colour,
      keepOpen: true,
      title: LEGEND,
      run: () => { localStorage.setItem("colourRows", colour ? "off" : "on"); setColour(!colour); },
    },
    {
      label: "Hide noise",
      note: on.length ? number(keyOf(on)) : undefined,
      title: "Leaves everyday events out of this view and of Export CSV. Nothing is deleted.",
      items: [
        ...NOISE.map((n) => ({
          label: n.label,
          checked: noise.includes(n.id),
          keepOpen: true,
          note: number(n.id),
          title: `Hides ${n.what}. The number is events in the whole timeline. Nothing is deleted.`,
          run: () => toggle(noise.includes(n.id) ? noise.filter((i) => i !== n.id) : [...noise, n.id]),
        })),
        "-",
        { label: "Show everything", disabled: !on.length, run: () => toggle([]) },
      ],
    },
  ];

  // Outside the menus, so that what is hidden and what was saved stay in sight.
  const notice = (
    <>
      {on.length > 0 && (
        <p className="note full" role="status" title={`Hidden: ${on.map((n) => n.what).join("; ")}. Nothing is deleted.`}>
          {number(keyOf(on))} noise events hidden (counted over the whole timeline) ·{" "}
          <button type="button" className="name-link" onClick={() => toggle([])}>show</button>
        </p>
      )}
      {(exporting || saved) && (
        <div className="note full message" role="status">
          <span>{exporting ? "Exporting tagged events…" : `Saved to ${saved}`}</span>
          {!exporting && <button type="button" aria-label="Dismiss message" title="Dismiss" onClick={() => setSaved("")}>×</button>}
        </div>
      )}
    </>
  );

  const tagging = picked && (
    <>
      <label>Tag<input value={tag} placeholder={several && !edited.tag && !tag ? "Unchanged" : undefined}
        onChange={(e) => { setTag(e.target.value); setEdited({ ...edited, tag: true }); }} /></label>
      <label>Note<textarea rows={3} value={note} placeholder={several && !edited.note && !note ? "Unchanged" : undefined}
        onChange={(e) => { setNote(e.target.value); setEdited({ ...edited, note: true }); }} /></label>
      <button className="primary" disabled={saving} onClick={save}>
        {several ? `Save tag on ${several.length} rows` : "Save tag"}
      </button>
    </>
  );

  return (
    <section className="split">
      <DataView source="events" initial={initial} hide={["id", "path", "note"]} onError={onError} onSelect={select}
        onDeselect={deselect} rowClass={colour ? kindClass : undefined} minimap={LEGEND} extra={extra} notice={notice}
        viewItems={viewItems} onViewClick={() => NOISE.forEach((n) => count([n]))}
        exportItems={[{ label: "Export tagged", disabled: exporting, run: report }]} />
      {picked && (
        <aside>
          {several ? (
            <>
              <div className="row tl-marked">
                <strong>{several.length} rows marked</strong>
                <button onClick={() => setPicked(undefined)}>Close</button>
              </div>
              {tagging}
            </>
          ) : (
            <>
              <div className="row">
                <button disabled={!picked.row.ts_utc} onClick={() => around(picked.row.ts_utc)}>
                  ±5 minutes
                </button>
                {file && <button onClick={() => only("", "contains", file)}>Same file</button>}
                {open && <button onClick={() => openFile(open)}>Open file</button>}
                <button onClick={() => setPicked(undefined)}>Close</button>
              </div>
              {tagging}
              <Fields entries={raw} />
            </>
          )}
        </aside>
      )}
    </section>
  );
}
