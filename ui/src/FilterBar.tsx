import { useState } from "react";
import { validTime, type Condition, type Filter, type Group, type Rule } from "./api";

export const EMPTY: Filter = { text: "", rule: { any: false, items: [] }, sort: "", descending: false, from: "", to: "" };

const OPERATORS = [
  "contains", "does not contain", "is", "is not", "starts with", "does not start with", "ends with",
  "does not end with", "is one of", "is not one of", "is empty", "is not empty", "before", "after",
  "between", "greater than", "less than",
];
const HINTS: Record<string, string> = {
  "is one of": "a | b | c",
  "is not one of": "a | b | c",
  before: "2020-04-12 14:30",
  after: "2020-04-12 14:30",
};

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
  const condition = (i: number, c: Condition) => (
    <div className="row" key={i}>
      <select aria-label="Column" value={c.column} onChange={(e) => replace(i, { ...c, column: e.target.value })}>
        <option value="">any column</option>
        {columns.map((name) => <option key={name}>{name}</option>)}
      </select>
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

type Props = { source: string; columns: string[]; filter: Filter; onChange: (f: Filter) => void };

export function FilterBar({ source, columns, filter, onChange }: Props) {
  const key = `filters:${source === "events" ? "events" : "table:" + source}`;
  const [saved, setSaved] = useState<Saved>(() => read(key));
  const [name, setName] = useState("");
  const [naming, setNaming] = useState(false);
  const used = filter.rule.items.length > 0 || filter.text !== "" || filter.from !== "" || filter.to !== "";
  const add = (rule: Rule) => onChange({ ...filter, rule: { ...filter.rule, items: [...filter.rule.items, rule] } });
  // The saved filter now on screen, if any.
  const shown = Object.keys(saved).find((n) => JSON.stringify({ ...EMPTY, ...saved[n] }) === JSON.stringify(filter));
  const forget = (gone: string) => {
    const next = Object.fromEntries(Object.entries(saved).filter(([n]) => n !== gone));
    localStorage.setItem(key, JSON.stringify(next));
    setSaved(next);
  };
  const save = () => {
    const next = { ...saved, [name]: filter };
    localStorage.setItem(key, JSON.stringify(next));
    setSaved(next);
    setName("");
    setNaming(false);
  };

  return (
    <div className="filters">
      <div className="row">
        <input className="search" placeholder="Search words" aria-label="Search" value={filter.text}
          onChange={(e) => onChange({ ...filter, text: e.target.value })} />
        <TimeInput label="From" value={filter.from} onChange={(from) => onChange({ ...filter, from })} />
        <TimeInput label="To" value={filter.to} onChange={(to) => onChange({ ...filter, to })} />
        <button onClick={() => add(newCondition())}>+ Condition</button>
        <button onClick={() => add({ any: true, items: [newCondition(), newCondition()] })}>+ OR group</button>
        <button onClick={() => onChange(EMPTY)}>Clear</button>
        {Object.keys(saved).length > 0 && (
          <select aria-label="Saved filters" value="" onChange={(e) => saved[e.target.value] && onChange({ ...EMPTY, ...saved[e.target.value] })}>
            <option value="">Saved filters…</option>
            {Object.keys(saved).map((n) => <option key={n}>{n}</option>)}
          </select>
        )}
        {shown && <button onClick={() => forget(shown)}>Delete “{shown}”</button>}
        {/* Always there, so nothing moves while typing. */}
        <button aria-expanded={naming} disabled={!used} onClick={() => setNaming(!naming)}>Save filter</button>
      </div>
      {naming && used && (
        <form className="row" onSubmit={(e) => { e.preventDefault(); if (name.trim()) save(); }}>
          <input className="name" autoFocus placeholder="Name this filter" value={name} onChange={(e) => setName(e.target.value)} />
          <button disabled={!name.trim()}>Save</button>
        </form>
      )}
      {filter.rule.items.length > 0 && (
        <GroupEditor group={filter.rule} columns={columns} onChange={(rule) => onChange({ ...filter, rule })} />
      )}
    </div>
  );
}
