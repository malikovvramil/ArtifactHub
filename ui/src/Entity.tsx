import { DataTable, useLayout, type Column } from "./DataTable";
import { useEffect, useRef, useState } from "react";
import { api, type Filter, type Kind, type Link, type Page, type Profile } from "./api";
import { tip } from "./DataView";
import { Detail, type Entry } from "./Detail";
import { EMPTY } from "./FilterBar";
import { label } from "./labels";
import { useTime } from "./time";

export type Target = { id: number; kind: Kind; value: string };
export type EntityProps = {
  /** Set by a "Trace" click elsewhere. */
  target?: Target;
  onOpen: (source: string, filter: Partial<Filter>) => void;
  onError: (s: string) => void;
};

const GROUPS = ["Execution", "File system", "Shortcuts and lists", "Registry", "Web", "Logs", "Network"];

/** Per table: the time to sort by (newest first) and the columns worth previewing. */
const VIEWS: Record<string, { sort?: string; columns: string[] }> = {
  events: { columns: ["ts_utc", "user_name", "artifact", "event_type", "path", "description"] },
  files: { sort: "modified", columns: ["path", "size", "created", "modified", "sha1"] },
  mftecmd_mft: { sort: "LastModified0x10", columns: ["FileName", "ParentPath", "FileSize", "Created0x10", "LastModified0x10", "InUse"] },
  pecmd_prefetch: { sort: "LastRun", columns: ["ExecutableName", "RunCount", "LastRun", "SourceFilename"] },
  pecmd_timeline: { sort: "RunTime", columns: ["RunTime", "ExecutableName"] },
  execution_chain: { sort: "Time", columns: ["Time", "Kind", "Program", "Arch", "CommandLine", "Decoded"] },
  decoded_commands: { sort: "Time", columns: ["Time", "Source", "Decoded", "CommandLine"] },
  recmd_registry_userassist: { sort: "LastExecuted", columns: ["ProgramName", "RunCounter", "LastExecuted"] },
  recmd_registry_bamdam: { sort: "ExecutionTime", columns: ["Program", "ExecutionTime"] },
  recmd_registry: { columns: ["Description", "ValueName", "ValueData", "KeyPath", "LastWriteTimestamp"] },
  appcompatcacheparser_shimcache: { sort: "LastModifiedTimeUTC", columns: ["Path", "LastModifiedTimeUTC", "Executed"] },
  amcacheparser_amcache_unassociatedfileentries: { sort: "FileKeyLastWriteTimestamp", columns: ["FullPath", "SHA1", "FileKeyLastWriteTimestamp"] },
  srum_network_usage: { sort: "Timestamp", columns: ["Timestamp", "ExeInfo", "UserName", "BytesSent", "BytesReceived"] },
  evtxecmd_evtx: { sort: "TimeCreated", columns: ["TimeCreated", "EventId", "MapDescription", "PayloadData1", "PayloadData2", "UserName"] },
  lecmd_lnk: { sort: "SourceModified", columns: ["LocalPath", "NetworkPath", "SourceModified", "SourceFile"] },
  jlecmd_automatic: { sort: "LastModified", columns: ["Path", "LastModified", "AppIdDescription"] },
  rbcmd_recyclebin: { sort: "DeletedOn", columns: ["FileName", "FileSize", "DeletedOn", "SourceName"] },
  sbecmd_shellbags: { sort: "LastInteracted", columns: ["AbsolutePath", "LastInteracted", "LastWriteTime"] },
  sqlecmd_chromiumbrowser_historyvisits: { sort: "VisitTime (UTC)", columns: ["VisitTime (UTC)", "URLTitle", "URL"] },
  sqlecmd_chromiumbrowser_downloads: { sort: "StartTime", columns: ["StartTime", "TargetPath", "TabURL"] },
  sqlecmd_firefox_history: { sort: "LastVisitDate", columns: ["LastVisitDate", "Title", "URL"] },
  webcache_entries: { sort: "AccessedTime", columns: ["AccessedTime", "Kind", "Url", "FileName"] },
};
const COLUMNS = 6;
const NO_COLUMN = -1;

const filterOf = (link: Link): Filter => ({
  ...EMPTY,
  rule: { any: false, items: [link.rule] },
  sort: VIEWS[link.source]?.sort ?? "",
  descending: true,
});

const SHOWN = 4;

/** One row per fact name; the same path written with `.\`, `C:\` or `/` counts once. */
function Facts({ facts }: { facts: [string, string][] }) {
  const [open, setOpen] = useState<string[]>([]);
  const time = useTime();
  // A fact may be a time with its kind after it, as in "2016-06-21 02:24:12 (Run)"; sentences stay as they are.
  const parts = (name: string, fact: string) => {
    const [, stamp, kind = ""] = /^(.*?)( \((?:[^()]|\([^()]*\))*\))?$/.exec(fact) ?? [fact, fact];
    return { text: time.show(stamp, name) + kind, zone: time.tag(name, [stamp]) };
  };
  const byName = new Map<string, Map<string, string>>();
  for (const [name, fact] of facts) {
    const key = name === "Path" ? fact.replace(/\//g, "\\").replace(/^(\.\\|c:\\|\\)/i, "").toLowerCase() : fact;
    const values = byName.get(name) ?? new Map<string, string>();
    if (!values.has(key) || /^[a-z]:/i.test(fact)) values.set(key, fact);
    byName.set(name, values);
  }
  return (
    <table className="facts">
      <tbody>
        {[...byName].map(([name, values]) => {
          const all = [...values.values()];
          const shown = open.includes(name) ? all : all.slice(0, SHOWN);
          return (
            <tr key={name}>
              <th scope="row">{name}</th>
              <td>
                {shown.map((v) => {
                  const { text, zone } = parts(name, v);
                  return <div key={v}>{text}{zone && <span className="zone">{zone}</span>}</div>;
                })}
                {all.length > shown.length && <button onClick={() => setOpen([...open, name])}>Show all {all.length}</button>}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

type CardProps = {
  link: Link;
  rows: number;
  onOpen: EntityProps["onOpen"];
  onSelect: (row: Entry[]) => void;
};

function LinkCard({ link, rows, onOpen, onSelect }: CardProps) {
  const [data, setData] = useState<Page>();
  const [error, setError] = useState("");
  const time = useTime();
  const layout = useLayout(`trace:${link.source}`);

  useEffect(() => {
    let current = true;
    api.page(link.source, filterOf(link), 0, rows).then(
      (p) => current && setData(p),
      (e) => current && setError(String(e)),
    );
    return () => void (current = false);
  }, []);

  // User first, then the columns named for this table, else the first ones that hold something.
  const at = (() => {
    if (!data) return [];
    const filled = (c: string) => {
      const i = data.columns.indexOf(c);
      return i !== NO_COLUMN && data.rows.some((r) => r[i]);
    };
    const named = (VIEWS[link.source]?.columns ?? []).filter(filled);
    const rest = named.length ? named : data.columns.filter((c) => c !== "id" && filled(c));
    const user = filled("User") ? ["User"] : [];
    return [...new Set([...user, ...rest])].slice(0, COLUMNS).map((c) => [c, data.columns.indexOf(c)] as const);
  })();
  const pick = (row: (string | null)[]) => data && onSelect(data.columns.map((c, i) => [c, row[i]]));
  const columns: Column<(string | null)[]>[] = at.map(([c, i]) => {
    const zone = data && time.tag(c, data.rows.map((r) => r[i]));
    return {
      id: c,
      head: <>{c}{zone && <span className="zone">{zone}</span>}</>,
      cell: (row) => time.show(row[i], c),
      td: (row) => ({ title: tip(time.show(row[i], c)) }),
    };
  });

  return (
    <div>
      <div className="row">
        <h3 title={link.source}>{label(link.source)}</h3>
        <span className={link.strength === "exact" ? "strength strong" : "strength weak"}>
          {link.strength === "exact" ? "exact match" : "name only"}
        </span>
        <span className="reason">{link.reason}</span>
        <button onClick={() => onOpen(link.source, filterOf(link))}>Open all {link.count.toLocaleString()}</button>
      </div>
      {error && <p className="error">{error}</p>}
      {!data && !error && <p className="note" role="status">Loading…</p>}
      {data && data.rows.length === 0 && <p className="note">No rows.</p>}
      {data && data.rows.length > 0 && (
        <div className="wide">
          <DataTable layout={layout} columns={columns} rows={data.rows}
            row={(row) => ({ tabIndex: 0, onClick: () => pick(row), onKeyDown: (e) => e.key === "Enter" && pick(row) })} />
        </div>
      )}
      {data && link.count > data.rows.length && (
        <p className="note">Showing {data.rows.length} of {link.count.toLocaleString()} rows, newest first.</p>
      )}
    </div>
  );
}

export function Entity({ target, onOpen, onError }: EntityProps) {
  const [kind, setKind] = useState<Kind>(target?.kind ?? "file");
  const [value, setValue] = useState(target?.value ?? "");
  const [profile, setProfile] = useState<Profile>();
  // Changes with every answer, so cards never keep rows of the previous subject.
  const [answer, setAnswer] = useState(0);
  const [busy, setBusy] = useState(false);
  const [row, setRow] = useState<Entry[]>();
  const time = useTime();
  const latest = useRef(0);

  const trace = (nextKind: Kind, nextValue: string) => {
    if (!nextValue.trim()) return;
    const id = ++latest.current;
    setBusy(true);
    setRow(undefined);
    setProfile(undefined);
    onError("");
    api.profile(nextKind, nextValue.trim()).then(
      (p) => {
        if (id !== latest.current) return;
        setProfile(p);
        setAnswer(id);
        setBusy(false);
      },
      (e) => {
        if (id !== latest.current) return;
        setBusy(false);
        onError(String(e));
      },
    );
  };

  useEffect(() => {
    if (!target) return;
    setKind(target.kind);
    setValue(target.value);
    trace(target.kind, target.value);
  }, [target?.id]);

  const timeline = profile?.links.filter((l) => l.source === "events") ?? [];
  const others = profile?.links.filter((l) => l.source !== "events") ?? [];
  const groups = [...new Set([...GROUPS, ...others.map((l) => l.group)])]
    .map((name) => [name, others.filter((l) => l.group === name)] as const)
    .filter(([, links]) => links.length > 0);
  const card = (link: Link, rows: number, i: number) => (
    <LinkCard key={`${answer}-${link.source}-${i}`} link={link} rows={rows} onOpen={onOpen} onSelect={setRow} />
  );

  return (
    <section className="split">
      <div className="answers page">
        <form className="row trace" onSubmit={(e) => { e.preventDefault(); trace(kind, value); }}>
          <select aria-label="What to trace" value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
            <option value="file">File or program</option>
            <option value="user">User</option>
            <option value="value">Any value</option>
          </select>
          <input aria-label="Value to trace" placeholder="tor.exe, a full path, a user name, a URL, IP or hash" value={value}
            onChange={(e) => setValue(e.target.value)} />
          <button className="primary" disabled={busy || !value.trim()}>{busy ? "Tracing…" : "Trace"}</button>
        </form>

        {!profile && !busy && (
          <p className="note">
            Trace shows every place one subject appears: a file or program (name or path), a user, or any value such
            as a URL, IP address or hash. The Trace button on a row opens it here too.
          </p>
        )}
        {busy && <p className="note" role="status">Looking through every table…</p>}

        {profile && (
          <>
            <h2>{profile.value}</h2>
            {profile.facts.length > 0 && <Facts key={answer} facts={profile.facts} />}
            {!time.utc && <p className="note">Times are shown in {time.zone}; a time written inside a sentence is still UTC.</p>}
            {profile.links.length === 0 && <p>Nothing mentions this.</p>}
            {profile.links.some((l) => l.strength !== "exact") && (
              <p className="note">“Name only” is not proof: a different file or account with the same name looks identical.</p>
            )}
            {timeline.map((l, i) => card(l, 30, i))}
            {groups.map(([name, links]) => (
              <div className="found" key={name}>
                <h2>{name}</h2>
                {links.map((l, i) => card(l, 8, i))}
              </div>
            ))}
          </>
        )}
      </div>
      {row && <Detail entries={row} onClose={() => setRow(undefined)} />}
    </section>
  );
}
