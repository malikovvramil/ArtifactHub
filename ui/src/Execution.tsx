import { useEffect, useState } from "react";
import { api, type Filter, type Page, type Rule } from "./api";
import { DataTable, useLayout, type Column } from "./DataTable";
import { Detail, type Entry } from "./Detail";
import { EMPTY } from "./FilterBar";
import { useTime } from "./time";

type Props = {
  onOpen: (source: string, filter: Partial<Filter>) => void;
  /** How Back undoes the last narrowing; without it, those kept are dropped. */
  onStep: (undo?: () => void) => void;
  onError: (s: string) => void;
};

const CHAIN = "execution_chain";
const DECODED = "decoded_commands";
const STEP = 500;
const RUN_BOX = 200;
const KINDS = ["Run box", "PowerShell started", "PowerShell stopped", "Prefetch run", "Encoded command"];
/** Programs that run text or fetch things, so a chain usually goes through one of them. */
const HOSTS = "powershell.exe|pwsh.exe|cmd.exe|mshta.exe|wscript.exe|cscript.exe|rundll32.exe|regsvr32.exe|certutil.exe|bitsadmin.exe|curl.exe|msiexec.exe|msbuild.exe|installutil.exe|wmic.exe";

const is = (column: string, op: string, value = ""): Rule => ({ column, op, value });
const where = (...items: Rule[]): Filter => ({ ...EMPTY, rule: { any: false, items } });
const shift = (time: string, minutes: number) =>
  new Date(Date.parse(time.slice(0, 19).replace(" ", "T") + "Z") + minutes * 60000).toISOString().slice(0, 19).replace("T", " ");

type Record_ = (string | null)[];
type ListProps = {
  name: string;
  page: Page;
  /** Columns to show; "What ran" is the command line, or else the program's path. */
  shown: string[];
  onSelect: (row: Entry[]) => void;
  around?: (time: string) => void;
};

function List({ name, page, shown, onSelect, around }: ListProps) {
  const time = useTime();
  const layout = useLayout(`execution:${name}`);
  const at = (row: Record_, column: string) => row[page.columns.indexOf(column)] ?? "";
  const value = (row: Record_, column: string) => (column === "What ran" ? at(row, "CommandLine") || at(row, "Path") : at(row, column));
  const pick = (row: Record_) => onSelect(page.columns.map((c, i) => [c, row[i]]));
  const columns: Column<Record_>[] = shown.map((c) => {
    const zone = c === "Time" ? time.tag(c, page.rows.map((r) => at(r, c))) : "";
    return {
      id: c,
      head: <>{c}{zone && <span className="zone">{zone}</span>}</>,
      cell: (row) => time.show(value(row, c), c),
      td: (row) => ({ title: value(row, c).slice(0, 2000) }),
    };
  });
  if (around) {
    columns.push({
      id: "around",
      title: "Around",
      head: "",
      cell: (row) => {
        const when = at(row, "Time");
        return when && (
          <button title="Show only what ran within 5 minutes of this" onClick={(e) => { e.stopPropagation(); around(when); }}>±5 min</button>
        );
      },
    });
  }
  return (
    <div className="wide">
      <DataTable layout={layout} columns={columns} rows={page.rows}
        row={(row) => ({ tabIndex: 0, onClick: () => pick(row), onKeyDown: (e) => e.key === "Enter" && pick(row) })} />
    </div>
  );
}

export function Execution({ onOpen, onStep, onError }: Props) {
  const [tables, setTables] = useState<Set<string>>();
  const [typed, setTyped] = useState<Page>();
  const [chain, setChain] = useState<Page>();
  const [encoded, setEncoded] = useState<Page>();
  const [text, setText] = useState("");
  const [kind, setKind] = useState("");
  const [hosts, setHosts] = useState(false);
  const [near, setNear] = useState("");
  const [offset, setOffset] = useState(0);
  const [row, setRow] = useState<Entry[]>();

  useEffect(() => {
    api.tables().then((list) => setTables(new Set(list.map(([t]) => t))), (e) => onError(String(e)));
  }, []);

  useEffect(() => {
    if (!tables?.has(CHAIN)) return;
    api.page(CHAIN, where(is("Kind", "is", "Run box")), 0, RUN_BOX).then(setTyped, (e) => onError(String(e)));
  }, [tables]);

  useEffect(() => {
    if (!tables?.has(DECODED)) return;
    let current = true;
    api.page(DECODED, { ...EMPTY, text, sort: "Time" }, 0, 200).then((p) => current && setEncoded(p), (e) => current && onError(String(e)));
    return () => void (current = false);
  }, [tables, text]);

  const rules = [is("Time", "is not empty")];
  if (kind) rules.push(is("Kind", "is", kind));
  if (hosts) rules.push(is("Program", "is one of", HOSTS));
  const filter: Filter = {
    ...where(...rules), text, sort: "Time",
    from: near && shift(near, -5), to: near && shift(near, 5),
  };

  useEffect(() => {
    if (!tables?.has(CHAIN)) return;
    let current = true;
    api.page(CHAIN, filter, offset, STEP).then((p) => {
      if (!current) return;
      // Back can return to a page that the filters since then no longer reach.
      if (offset && offset >= p.total) setOffset(0);
      else setChain(p);
    }, (e) => current && onError(String(e)));
    return () => void (current = false);
  }, [tables, text, kind, hosts, near, offset]);

  if (!tables) return <section className="page"><p role="status">Loading…</p></section>;
  if (!tables.has(CHAIN) && !tables.has(DECODED)) {
    return (
      <section className="page">
        <p>No Run box entry, PowerShell event, Prefetch run or encoded command was found in the parsed results.</p>
      </section>
    );
  }

  const change = <T,>(set: (v: T) => void) => (v: T) => {
    set(v);
    setOffset(0);
    setRow(undefined);
  };
  const narrow = (time: string) => {
    if (time === near) return;
    const [was, at] = [near, offset];
    onStep(() => {
      setNear(was);
      setOffset(at);
      setRow(undefined);
    });
    change(setNear)(time);
  };
  const widen = () => {
    onStep();
    change(setNear)("");
  };

  return (
    <section className="split">
      <div className="answers page">
        {typed && typed.total > 0 && (
          <div>
            <h2>Typed in the Run box</h2>
            <p className="note">Newest first for each user. Windows keeps a time for the newest entry only.</p>
            {typed.total > typed.rows.length && (
              <div className="row">
                <span className="note">Only the first {typed.rows.length.toLocaleString()} of {typed.total.toLocaleString()} entries are listed here.</span>
                <button onClick={() => onOpen(CHAIN, where(is("Kind", "is", "Run box")))}>Open all {typed.total.toLocaleString()}</button>
              </div>
            )}
            <List name="typed" page={typed} shown={["User", "Time", "What ran", "Decoded"]} onSelect={setRow} />
          </div>
        )}

        {tables.has(CHAIN) && (
          <div>
            <h2>In time order</h2>
            <div className="row">
              <input aria-label="Filter the chain" placeholder="Filter by any text, also decoded" value={text}
                onChange={(e) => change(setText)(e.target.value)} />
              <select aria-label="Kind" value={kind} onChange={(e) => change(setKind)(e.target.value)}>
                <option value="">every kind</option>
                {KINDS.map((k) => <option key={k}>{k}</option>)}
              </select>
              <label className="check" title={HOSTS.replace(/\|/g, ", ")}>
                <input type="checkbox" checked={hosts} onChange={(e) => change(setHosts)(e.target.checked)} />
                Only script hosts and download tools
              </label>
              {near && <button onClick={widen}>Show all times</button>}
              {chain && <button onClick={() => onOpen(CHAIN, filter)}>Open all {chain.total.toLocaleString()}</button>}
            </div>
            <p className="note">
              A Prefetch run proves the program ran, not with which arguments. 32-bit and 64-bit copies of a program are listed apart.
            </p>
            {!chain && <p role="status">Loading…</p>}
            {chain && chain.rows.length === 0 && <p className="note">Nothing matches.</p>}
            {chain && chain.rows.length > 0 && (
              <List name="chain" page={chain} shown={["Time", "Kind", "Program", "Arch", "What ran", "Decoded", "User"]}
                onSelect={setRow} around={narrow} />
            )}
            {chain && chain.total > STEP && (
              <div className="row">
                <button disabled={offset === 0} onClick={() => setOffset(offset - STEP)}>Earlier</button>
                <button disabled={offset + STEP >= chain.total} onClick={() => setOffset(offset + STEP)}>Later</button>
                <span className="note">
                  {(offset + 1).toLocaleString()}–{Math.min(offset + STEP, chain.total).toLocaleString()} of {chain.total.toLocaleString()}
                </span>
              </div>
            )}
          </div>
        )}

        {encoded && encoded.total > 0 && (
          <div>
            <h2>Encoded commands, decoded</h2>
            <div className="row">
              <p className="note">From event logs, the Run box, autoruns and scheduled tasks. Decoded to be read, never run.</p>
              <button onClick={() => onOpen(DECODED, { text })}>Open all {encoded.total.toLocaleString()}</button>
            </div>
            <List name="decoded" page={encoded} shown={["Time", "Source", "Decoded", "CommandLine", "User"]} onSelect={setRow} />
          </div>
        )}
      </div>
      {row && <Detail entries={row} onClose={() => setRow(undefined)} />}
    </section>
  );
}
