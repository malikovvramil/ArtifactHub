import { useState } from "react";
import { validTime, type Condition, type Filter, type Group, type Rule } from "./api";
import { MenuButton, type MenuEntry } from "./Menu";
import "./filters.css";

export const EMPTY: Filter = { text: "", rule: { any: false, items: [] }, sort: "", descending: false, from: "", to: "" };

// Each operator and what inverting turns it into.
const PAIRS = [
  ["contains", "does not contain"], ["is", "is not"], ["starts with", "does not start with"],
  ["ends with", "does not end with"], ["is one of", "is not one of"], ["is empty", "is not empty"], ["before", "after"],
];
const INVERSE: Record<string, string> = Object.fromEntries(PAIRS.flatMap(([a, b]) => [[a, b], [b, a]]));
const OPERATORS = [...PAIRS.flat(), "between", "greater than", "less than"];
const HINTS: Record<string, string> = {
  "is one of": "a | b | c",
  "is not one of": "a | b | c",
  before: "2020-04-12 14:30",
  after: "2020-04-12 14:30",
};
const SYNTAX = `Every word must appear, in any column.
-word  leave out rows with it
"exact phrase"
a OR b  either one (OR in capitals)
column:value  look in one column, e.g. user:ann
Put quotes around a word that starts with "-" to search for it.`;

type TimeProps = { label: string; value: string; onChange: (v: string) => void };

/** Plain text, so a time copied from any row can be pasted in. */
export function TimeInput({ label, value, onChange }: TimeProps) {
  return (
    <input className="time" aria-label={label} placeholder={`${label}: YYYY-MM-DD HH:MM`} value={value}
      aria-invalid={value !== "" && !validTime(value)} onChange={(e) => onChange(e.target.value)} />
  );
}

export const isGroup = (r: Rule): r is Group => "items" in r;

function GroupEditor({ group, columns, onChange }: { group: Group; columns: string[]; onChange: (g: Group) => void }) {
  const replace = (i: number, rule: Rule | null) =>
    onChange({ ...group, items: group.items.flatMap((r, n) => (n !== i ? [r] : rule ? [rule] : [])) });
  const toggle = (i: number, c: Condition, on: boolean) => {
    // No "off: false", so that a saved filter still reads as the same one.
    const { off, ...rest } = c;
    replace(i, on ? rest : { ...rest, off: true });
  };
  const condition = (i: number, c: Condition) => (
    <div className={c.off ? "row condition off" : "row condition"} key={i}>
      <input type="checkbox" aria-label="Apply condition" checked={!c.off} onChange={(e) => toggle(i, c, e.target.checked)}
        title={c.off ? "Off: kept, but not applied" : "Untick to keep this condition without applying it"} />
      <select aria-label="Column" value={c.column} onChange={(e) => replace(i, { ...c, column: e.target.value })}>
        <option value="">any column</option>
        {columns.map((name) => <option key={name}>{name}</option>)}
      </select>
      {/* Hidden, not removed, where there is no opposite, so that the row stays lined up. */}
      <button type="button" className="invert" aria-label="Invert condition" disabled={!INVERSE[c.op]}
        title={`Invert: “${c.op}” to “${INVERSE[c.op]}”`} onClick={() => replace(i, { ...c, op: INVERSE[c.op] })}>
        ⇄
      </button>
      <select aria-label="Operator" value={c.op} onChange={(e) => replace(i, { ...c, op: e.target.value })}>
        {OPERATORS.map((op) => <option key={op}>{op}</option>)}
      </select>
      {c.op === "between" && (
        <>
          <TimeInput label="From" value={c.value.split("|")[0] ?? ""}
            onChange={(v) => replace(i, { ...c, value: `${v}|${c.value.split("|")[1] ?? ""}` })} />
          <TimeInput label="To" value={c.value.split("|")[1] ?? ""}
            onChange={(v) => replace(i, { ...c, value: `${c.value.split("|")[0] ?? ""}|${v}` })} />
        </>
      )}
      {!c.op.endsWith("empty") && c.op !== "between" && (
        <input aria-label="Value" placeholder={HINTS[c.op] ?? "value"} value={c.value}
          onChange={(e) => replace(i, { ...c, value: e.target.value })} />
      )}
      <button aria-label="Remove condition" onClick={() => replace(i, null)}>×</button>
    </div>
  );

  return (
    <div className="group">
      {group.items.length > 1 && (
        <label className="check">
          Match
          <select value={group.any ? "any" : "all"} onChange={(e) => onChange({ ...group, any: e.target.value === "any" })}>
            <option value="all">all of these</option>
            <option value="any">any of these</option>
          </select>
        </label>
      )}
      {group.items.map((rule, i) =>
        isGroup(rule) ? (
          <div className="nested" key={i}>
            <GroupEditor group={rule} columns={columns} onChange={(g) => replace(i, g.items.length ? g : null)} />
          </div>
        ) : condition(i, rule),
      )}
    </div>
  );
}

const newCondition = (): Condition => ({ column: "", op: "contains", value: "" });

type Saved = Record<string, Filter>;
const read = (key: string): Saved => {
  try {
    return JSON.parse(localStorage.getItem(key) ?? "{}");
  } catch {
    return {};
  }
};

/** `children` are the table's own buttons, at the end of the same row. */
type Props = { source: string; columns: string[]; filter: Filter; onChange: (f: Filter) => void; children?: React.ReactNode };

export function FilterBar({ source, columns, filter, onChange, children }: Props) {
  const key = `filters:${source === "events" ? "events" : "table:" + source}`;
  const [saved, setSaved] = useState<Saved>(() => read(key));
  const [name, setName] = useState("");
  const [naming, setNaming] = useState(false);
  const used = filter.rule.items.length > 0 || filter.text !== "" || filter.from !== "" || filter.to !== "";
  const add = (rule: Rule) => onChange({ ...filter, rule: { ...filter.rule, items: [...filter.rule.items, rule] } });
  const names = Object.keys(saved);
  // The saved filter now on screen, if any.
  const shown = names.find((n) => JSON.stringify({ ...EMPTY, ...saved[n] }) === JSON.stringify(filter));
  const keep = (next: Saved) => {
    localStorage.setItem(key, JSON.stringify(next));
    setSaved(next);
  };
  const forget = (gone: string) => keep(Object.fromEntries(Object.entries(saved).filter(([n]) => n !== gone)));
  const save = () => {
    keep({ ...saved, [name.trim()]: filter });
    setName("");
    setNaming(false);
  };

  const entries: MenuEntry[] = [
    { label: "Add condition", run: () => add(newCondition()) },
    { label: "Add OR group (any of these)", run: () => add({ any: true, items: [newCondition(), newCondition()] }) },
    "-",
    ...names.map((n) => ({ label: n, checked: n === shown, run: () => onChange({ ...EMPTY, ...saved[n] }) })),
    names.length === 0 && { label: "No saved filters yet", disabled: true },
    "-",
    { label: "Save current filter…", disabled: !used, run: () => setNaming(true) },
    // Two steps, so that one stray click deletes nothing.
    { label: "Delete a saved filter", items: names.map((n) => ({ label: `Delete “${n}”`, items: [{ label: "Yes, delete", run: () => forget(n) }] })) },
  ];

  return (
    <div className="filters">
      {/* The same buttons are always here, so nothing moves while typing or saving. */}
      <div className="row">
        <input className="search" placeholder="Search words" aria-label="Search" title={SYNTAX} value={filter.text}
          onChange={(e) => onChange({ ...filter, text: e.target.value })} />
        <TimeInput label="From" value={filter.from} onChange={(from) => onChange({ ...filter, from })} />
        <TimeInput label="To" value={filter.to} onChange={(to) => onChange({ ...filter, to })} />
        <MenuButton label="Filters ▾" title="Add a condition; save or apply filters" items={entries} />
        <button onClick={() => { setNaming(false); onChange(EMPTY); }}>Clear</button>
        {children}
      </div>
      {naming && used && (
        <form className="row" onSubmit={(e) => { e.preventDefault(); if (name.trim()) save(); }}
          onKeyDown={(e) => e.key === "Escape" && setNaming(false)}>
          <input className="name" autoFocus placeholder="Name this filter" value={name} onChange={(e) => setName(e.target.value)} />
          <button disabled={!name.trim()}>{names.includes(name.trim()) ? "Replace" : "Save"}</button>
          <button type="button" onClick={() => setNaming(false)}>Cancel</button>
        </form>
      )}
      {filter.rule.items.length > 0 && (
        <GroupEditor group={filter.rule} columns={columns} onChange={(rule) => onChange({ ...filter, rule })} />
      )}
    </div>
  );
}
