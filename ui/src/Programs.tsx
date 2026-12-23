import { useContext, useEffect, useState } from "react";
import { api, type Program } from "./api";
import { Trace } from "./context";
import { DataTable, type Column } from "./DataTable";
import { useTime } from "./time";

export type ProgramsProps = { onError: (s: string) => void };

const SOURCES = [
  { key: "prefetch", title: "Prefetch", proof: true, means: "the program ran" },
  { key: "userassist", title: "UserAssist", proof: true, means: "a user started it from the desktop" },
  { key: "bam", title: "BAM", proof: true, means: "it ran under a user account (Windows 10 1709 and later)" },
  { key: "shimcache", title: "Shimcache", proof: false, means: "Windows saw the file; on Windows 10 this does not show it ran" },
  { key: "amcache", title: "Amcache", proof: false, means: "the file was present and inventoried; not proof it ran" },
  { key: "srum", title: "SRUM", proof: false, means: "Windows recorded resource use by it; its timestamps are not run times, so they do not count for Last run" },
];
const STEP = 500;

const rowsIn = (p: Program, key: string) => p.sources.find(([s]) => s === key)?.[1] ?? 0;

type Sort = { key: string; descending: boolean };

export function Programs({ onError }: ProgramsProps) {
  const trace = useContext(Trace);
  const time = useTime();
  const [list, setList] = useState<Program[]>();
  const [failed, setFailed] = useState(false);
  const [text, setText] = useState("");
  const [seen, setSeen] = useState("");
  const [sort, setSort] = useState<Sort>({ key: "last_run", descending: true });
  const [shown, setShown] = useState(STEP);

  useEffect(() => {
    api.programs().then(setList, (e) => {
      setFailed(true);
      onError(String(e));
    });
  }, []);

  if (failed) return <section className="page"><p>The program list could not be read.</p></section>;
  if (!list) return <section className="page"><p role="status">Collecting programs from every source…</p></section>;

  const present = SOURCES.filter((s) => list.some((p) => rowsIn(p, s.key) > 0));
  const absent = SOURCES.filter((s) => !present.includes(s));
  const wanted = text.trim().toLowerCase();
  const matching = list.filter((p) => {
    if (wanted && !`${p.name} ${p.users.join(" ")}`.toLowerCase().includes(wanted)) return false;
    if (seen === "proof") return SOURCES.some((s) => s.proof && rowsIn(p, s.key) > 0);
    return !seen || rowsIn(p, seen) > 0;
  });

  const valueOf = (p: Program): string | number =>
    sort.key === "name" ? p.name
      : sort.key === "last_run" ? p.last_run ?? ""
      : sort.key === "users" ? p.users.join(", ")
      : rowsIn(p, sort.key);
  const sorted = [...matching].sort((a, b) => {
    const [x, y] = [valueOf(a), valueOf(b)];
    // Programs without a value stay at the bottom in either direction.
    if (!x !== !y) return x ? -1 : 1;
    const order = typeof x === "number" ? x - (y as number) : x.localeCompare(y as string);
    return (sort.descending ? -order : order) || a.name.localeCompare(b.name);
  });

  const column = (id: string, title: string, cell: Column<Program>["cell"], more?: Partial<Column<Program>>): Column<Program> => ({
    id,
    title,
    th: { "aria-sort": sort.key === id ? (sort.descending ? "descending" : "ascending") : undefined },
    head: (
      <button className="head" onClick={() => setSort({ key: id, descending: sort.key === id ? !sort.descending : id !== "name" && id !== "users" })}>
        {title}{sort.key === id ? (sort.descending ? " ↓" : " ↑") : ""}
      </button>
    ),
    cell,
    ...more,
  });
  const columns = [
    column("name", "Program", (p) => <button className="name-link" title={`Trace ${p.name}`} onClick={() => trace("file", p.name)}>{p.name}</button>,
      { td: (p) => ({ title: p.name }) }),
    ...present.map((s) => column(s.key, s.title, (p) => rowsIn(p, s.key) || "", { className: "num" })),
    column("last_run", `Last run (${time.zone})`, (p) => time.show(p.last_run)),
    column("users", "Users", (p) => p.users.join(", "), { td: (p) => ({ title: p.users.join(", ") }) }),
  ];
  const reset = <T,>(set: (v: T) => void) => (v: T) => {
    set(v);
    setShown(STEP);
  };

  return (
    <section className="page programs">
      <div className="row">
        <input aria-label="Filter programs" placeholder="Filter by program or user" value={text}
          onChange={(e) => reset(setText)(e.target.value)} />
        <select aria-label="Seen in" value={seen} onChange={(e) => reset(setSeen)(e.target.value)}>
          <option value="">Seen in: any source</option>
          <option value="proof">Proof it ran (Prefetch, UserAssist, BAM)</option>
          {present.map((s) => <option key={s.key} value={s.key}>Seen in: {s.title}</option>)}
        </select>
        <span className="note">{matching.length.toLocaleString()} of {list.length.toLocaleString()} programs</span>
      </div>
      <ul className="legend">
        {present.map((s) => <li key={s.key}><strong>{s.title}</strong>: {s.means}.</li>)}
      </ul>
      {absent.length > 0 && <p className="note">No data from: {absent.map((s) => s.title).join(", ")}.</p>}
      {list.length === 0 && <p>No program was found. Run the parsers on the Case screen.</p>}
      {list.length > 0 && matching.length === 0 && <p>No program matches.</p>}
      {matching.length > 0 && (
        <DataTable name="programs" className="matrix" columns={columns} rows={sorted.slice(0, shown)} rowKey={(p) => p.name} />
      )}
      {sorted.length > shown && (
        <button onClick={() => setShown(shown + STEP)}>Show more ({(sorted.length - shown).toLocaleString()} left)</button>
      )}
    </section>
  );
}
