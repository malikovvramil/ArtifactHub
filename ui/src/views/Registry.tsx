import { useContext, useEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent } from "react";
import { api, type RegHit, type RegKey, type RegValue } from "../api";
import { DecodeValue } from "../context";
import { DataTable, type Column } from "../DataTable";
import { tip } from "../DataView";
import { Menu, type MenuEntry } from "../Menu";
import { CopyButton, useBack, useTimeText, Waiting } from "./common";
import { candidates, join, QUICK } from "./regpath";

// Height of one tree row; views.css uses the same.
const ROW = 22;
const MAX_HITS = 500;

type Node = { key: string; name: string; depth: number; open: boolean; leaf: boolean };
type Open = { x: number; y: number; items: MenuEntry[]; label: string; anchor?: HTMLElement };

const lower = (s: string) => s.toLowerCase();

// Where each hive was last left, so that coming back (from the decoder, say) lands there.
const lastKeys = new Map<string, string>();

/** A value's data as the decoder should get it: without the hex copy of a number or the length note. */
const bare = (data: string) => data.replace(/ \(0x[0-9a-f]+\)$| … \(\d+ bytes\)$/, "");

const copy = (label: string, text: string) => ({ label, run: () => void navigator.clipboard.writeText(text) });

/** The shared menu as a layer of the viewer, so that Esc and Back close it and not the file. */
function Layer({ menu, onClose }: { menu: Open; onClose: () => void }) {
  useBack(onClose);
  return <Menu x={menu.x} y={menu.y} items={menu.items} label={menu.label} anchor={menu.anchor} onClose={onClose} />;
}

/** A registry hive as a tree of keys and a table of values, as the file itself holds them. */
export function RegistryView({ path }: { path: string }) {
  const [loaded, setLoaded] = useState(new Map<string, RegKey>());
  const [expanded, setExpanded] = useState(new Set([""]));
  const [selected, setSelected] = useState<string>();
  const [valueName, setValueName] = useState<string>();
  const [typed, setTyped] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [quick, setQuick] = useState<[string, string][]>([]);
  const [controlSet, setControlSet] = useState("");
  const [words, setWords] = useState("");
  const [results, setResults] = useState<{ words: string; hits?: RegHit[]; error?: string }>();
  const [menu, setMenu] = useState<Open>();
  const [scroll, setScroll] = useState(0);
  const timeText = useTimeText();
  const decode = useContext(DecodeValue);

  const asked = useRef(new Map<string, Promise<RegKey>>());
  const turn = useRef(0);
  const searchTurn = useRef(0);
  const reveal = useRef(false);
  const tree = useRef<HTMLDivElement>(null);
  const closeMenu = () => setMenu(undefined);

  const load = (key: string) => {
    const id = lower(key);
    let answer = asked.current.get(id);
    if (!answer) {
      answer = api.registryKey(path, key).then((found) => {
        setLoaded((before) => new Map(before).set(id, found));
        return found;
      });
      answer.catch(() => asked.current.delete(id));
      asked.current.set(id, answer);
    }
    return answer;
  };

  /** Show a key, with the tree opened down to it. */
  const go = async (key: string, value?: string) => {
    const mine = ++turn.current;
    setBusy(true);
    setError("");
    try {
      const parts = key ? key.split("\\") : [];
      const above = parts.map((_, i) => parts.slice(0, i).join("\\"));
      for (const parent of above) await load(parent);
      const found = await load(key);
      if (mine !== turn.current) return;
      setExpanded((before) => new Set([...before, ...above.map(lower)]));
      setSelected(found.path);
      lastKeys.set(path, found.path);
      setTyped(found.path);
      setValueName(value);
      reveal.current = true;
    } catch (e) {
      if (mine === turn.current) setError(String(e));
    }
    if (mine === turn.current) setBusy(false);
  };

  // Which control set "CurrentControlSet" means is written in the hive itself.
  const setup = useRef<Promise<string>>(null);
  useEffect(() => {
    let current = true;
    setup.current = (async () => {
      const root = await load("");
      const top = new Set(root.subkeys.map(lower));
      let set = "ControlSet001";
      if (top.has("select")) {
        const number = parseInt((await load("Select")).values.find((v) => lower(v.name) === "current")?.data ?? "", 10);
        if (number > 0 && number < 1000) set = `ControlSet${String(number).padStart(3, "0")}`;
        if (current) setControlSet(set);
      }
      return set;
    })().catch(() => "ControlSet001");

    // Offer only the places this hive really has, asking for them one at a time.
    (async () => {
      const set = await setup.current!;
      const top = new Set((await load("")).subkeys.map(lower));
      for (const [label, place] of QUICK) {
        const key = place.replace(/^CCS\\/, `${set}\\`);
        if (!current) return;
        if (!top.has(lower(key.split("\\")[0]))) continue;
        try {
          await load(key);
          if (current) setQuick((before) => [...before, [label, key]]);
        } catch {
          // This hive does not have it.
        }
      }
    })().catch(() => {});
    // The key left last time may belong to another case's file; then start at the root.
    const last = lastKeys.get(path);
    if (last) load(last).then(() => go(last), () => go(""));
    else go("");
    return () => void (current = false);
  }, []);

  /** A typed or pasted path: a key, or a key followed by the name of one of its values. */
  const jump = async () => {
    const mine = ++turn.current;
    setBusy(true);
    setError("");
    const list = candidates(typed, (await setup.current) ?? "ControlSet001");
    let failure = "";
    for (const key of list) {
      try {
        const found = await load(key);
        if (mine === turn.current) go(found.path);
        return;
      } catch (e) {
        failure ||= String(e);
      }
    }
    for (const key of list) {
      const cut = key.lastIndexOf("\\");
      try {
        const found = await load(key.slice(0, Math.max(cut, 0)));
        const value = found.values.find((v) => lower(v.name) === lower(key.slice(cut + 1)));
        if (!value) continue;
        if (mine === turn.current) go(found.path, value.name);
        return;
      } catch {
        // The parent is not there either.
      }
    }
    if (mine !== turn.current) return;
    setBusy(false);
    setError(failure);
  };

  const find = () => {
    const wanted = words.trim();
    if (!wanted) return;
    const mine = ++searchTurn.current;
    setResults({ words: wanted });
    api.registryFind(path, wanted).then(
      (hits) => mine === searchTurn.current && setResults({ words: wanted, hits }),
      (e) => mine === searchTurn.current && setResults({ words: wanted, error: String(e) }),
    );
  };

  const rows = useMemo(() => {
    const list: Node[] = [];
    const walk = (key: string, name: string, depth: number) => {
      const data = loaded.get(lower(key));
      const open = expanded.has(lower(key));
      list.push({ key, name, depth, open, leaf: data?.subkeys.length === 0 });
      if (open && data) for (const sub of data.subkeys) walk(join(key, sub), sub, depth + 1);
    };
    walk("", "(root)", 0);
    return list;
  }, [loaded, expanded]);

  const current = selected === undefined ? -1 : rows.findIndex((r) => lower(r.key) === lower(selected));

  // Bring a key reached by a jump or a search result into sight.
  useEffect(() => {
    const box = tree.current;
    if (!reveal.current || !box || current < 0) return;
    reveal.current = false;
    const top = current * ROW;
    if (top < box.scrollTop || top + ROW > box.scrollTop + box.clientHeight) box.scrollTop = Math.max(0, top - box.clientHeight / 3);
  }, [current, selected]);

  const key = selected === undefined ? undefined : loaded.get(lower(selected));
  const values = useMemo(
    () => [...(key?.values ?? [])].sort((a, b) =>
      Number(b.name === "(default)") - Number(a.name === "(default)") || a.name.localeCompare(b.name)),
    [key],
  );
  const value = values.find((v) => v.name === valueName);

  useEffect(() => {
    if (valueName !== undefined) document.getElementById("reg-value")?.scrollIntoView({ block: "nearest" });
  }, [key, valueName]);

  const toggle = (node: Node) => {
    const id = lower(node.key);
    setExpanded((before) => {
      const next = new Set(before);
      if (!next.delete(id)) next.add(id);
      return next;
    });
    if (!node.open) load(node.key).catch((e) => setError(String(e)));
  };

  const arrows = (e: KeyboardEvent) => {
    const node = rows[current];
    if (!node || e.altKey || e.ctrlKey) return;
    const move = (to: number) => go(rows[Math.min(Math.max(to, 0), rows.length - 1)].key);
    if (e.key === "ArrowDown") move(current + 1);
    else if (e.key === "ArrowUp") move(current - 1);
    else if (e.key === "Home") move(0);
    else if (e.key === "End") move(rows.length - 1);
    else if (e.key === "ArrowRight") {
      if (!node.open && !node.leaf) toggle(node);
      else if (rows[current + 1]?.depth > node.depth) move(current + 1);
    } else if (e.key === "ArrowLeft") {
      if (node.open && !node.leaf && node.key) toggle(node);
      else if (node.key) go(node.key.slice(0, Math.max(node.key.lastIndexOf("\\"), 0)));
    } else return;
    e.preventDefault();
  };

  const context = (e: MouseEvent, label: string, items: MenuEntry[]) => {
    e.preventDefault();
    setMenu({ x: e.clientX, y: e.clientY, label, items });
  };
  /** Drops a menu under the pressed button; a second press closes it. */
  const drop = (button: HTMLElement, label: string, items: MenuEntry[]) => {
    const box = button.getBoundingClientRect();
    setMenu(menu?.anchor === button ? undefined : { x: box.left, y: box.bottom + 2, label, items, anchor: button });
  };
  const copies = (v: RegValue) => [
    copy("Data", v.data),
    copy("Name", v.name),
    !!v.note && copy("Decoded date", timeText(v.note).replace(/^as [^:]+: /, "")),
    copy("Key path", selected ?? ""),
  ];
  const valueMenu = (e: MouseEvent, v: RegValue) => {
    setValueName(v.name);
    context(e, v.name, [
      { label: "Copy", items: copies(v) },
      { label: "Decode data", disabled: !v.data, run: () => decode(bare(v.data)) },
    ]);
  };

  const columns: Column<RegValue>[] = [
    { id: "Name", className: "reg-name", cell: (v) => v.name, td: (v) => ({ title: v.name }) },
    { id: "Type", cell: (v) => v.kind },
    { id: "Data", className: "reg-data", cell: (v) => v.data, td: (v) => ({ title: tip(v.data) }) },
    { id: "Number read as date", cell: (v) => timeText(v.note) },
  ];

  const root = loaded.get("");
  if (!root) return <Waiting error={error} />;
  const first = Math.max(0, Math.floor(scroll / ROW) - 10);
  const visible = rows.slice(first, first + Math.ceil(window.innerHeight / ROW) + 20);

  return (
    <>
      <div className="viewer-bar">
        <form className="reg-path" onSubmit={(e) => { e.preventDefault(); jump(); }}>
          <input aria-label="Key path" placeholder="Type or paste a key path, e.g. HKLM\SYSTEM\CurrentControlSet\Services"
            spellCheck={false} value={typed} onChange={(e) => setTyped(e.target.value)} />
          <button>Go</button>
        </form>
        {quick.length > 0 && (
          <button type="button" aria-haspopup="menu" aria-expanded={menu?.label === "Common keys"}
            onClick={(e) => drop(e.currentTarget, "Common keys",
              quick.map(([label, place]) => ({ label, title: place, run: () => void go(place) })))}>
            Common keys ▾
          </button>
        )}
        <CopyButton text={selected ?? ""} label="Copy path" disabled={!selected} />
        <form onSubmit={(e) => { e.preventDefault(); find(); }}>
          <input className="view-search" type="search" aria-label="Find in the hive" placeholder="Find a name or text value…"
            value={words} onChange={(e) => setWords(e.target.value)} />
          <button disabled={!words.trim()}>Find</button>
        </form>
      </div>
      {root.dirty && (
        <p className="viewer-bar reg-dirty">
          <strong>Unsaved changes exist.</strong> These values are what the file itself holds; transaction logs are not applied,
          so the Artifacts &gt; Registry tables (logs applied) may differ.
        </p>
      )}
      {controlSet && controlSet !== "ControlSet001" && (
        <p className="viewer-bar">CurrentControlSet means {controlSet} in this hive (Select\Current).</p>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="split">
        <div ref={tree} className="reg-tree" role="tree" aria-label="Keys" tabIndex={0} onKeyDown={arrows}
          aria-activedescendant={current >= first && current < first + visible.length ? "reg-key" : undefined}
          onScroll={(e) => setScroll(e.currentTarget.scrollTop)}>
          <div style={{ height: rows.length * ROW, paddingTop: first * ROW }}>
            {visible.map((node, i) => (
              <div key={first + i} id={first + i === current ? "reg-key" : undefined} role="treeitem" aria-level={node.depth + 1}
                aria-selected={first + i === current} aria-expanded={node.leaf ? undefined : node.open}
                className={first + i === current ? "reg-node selected" : "reg-node"} title={node.name}
                style={{ paddingLeft: 6 + node.depth * 14 }}
                onClick={() => { go(node.key); tree.current?.focus({ preventScroll: true }); }}
                onDoubleClick={() => !node.leaf && toggle(node)}
                onContextMenu={(e) => context(e, node.name, [{ label: "Copy", items: [copy("Key path", node.key), copy("Key name", node.name)] }])}>
                <span className="reg-twist" onClick={(e) => { e.stopPropagation(); if (!node.leaf) toggle(node); }}>
                  {node.leaf ? "" : node.open ? "▾" : "▸"}
                </span>
                {node.name}
              </div>
            ))}
          </div>
        </div>
        <div className="main">
          <p className="viewer-bar">
            <span>{key?.last_written ? `Last written: ${timeText(`${key.last_written} UTC`)}` : "Last written: not recorded"}</span>
            <span>· {values.length} values · {key?.subkeys.length ?? 0} subkeys</span>
            {busy && <span role="status">· Loading…</span>}
          </p>
          <div className="grid">
            <DataTable name="registry-values" className="reg-values" columns={columns} rows={values}
              row={(v) => ({
                id: v.name === valueName ? "reg-value" : undefined, className: v.name === valueName ? "selected" : undefined,
                tabIndex: 0, onClick: () => setValueName(v.name), onKeyDown: (e) => e.key === "Enter" && setValueName(v.name),
                onContextMenu: (e) => valueMenu(e, v),
              })} />
            {key && values.length === 0 && <p className="note">This key has no values.</p>}
          </div>
          {value && (
            <div className="reg-value">
              <div className="row">
                <strong>{value.name}</strong>
                <span className="reason">{value.kind}</span>
                <button aria-haspopup="menu" aria-expanded={menu?.label === "Copy value"}
                  onClick={(e) => drop(e.currentTarget, "Copy value", copies(value))}>
                  Copy ▾
                </button>
                <button disabled={!value.data} onClick={() => decode(bare(value.data))}>Decode data</button>
                <button onClick={() => setValueName(undefined)}>Close</button>
              </div>
              <p>{value.data || "(empty)"}</p>
              {value.note && <p className="reason">{timeText(value.note)}</p>}
            </div>
          )}
        </div>
        {results && (
          <aside className="reg-results">
            <div className="row">
              <strong>“{results.words}”</strong>
              <button onClick={() => { searchTurn.current++; setResults(undefined); }}>Close</button>
            </div>
            {!results.hits ? <Waiting error={results.error} /> : (
              <>
                <span className="reason" role="status">
                  {results.hits.length === 0 ? "Nothing found." : results.hits.length >= MAX_HITS ? `The first ${MAX_HITS} matches` : `${results.hits.length} matches`}
                </span>
                {results.hits.map((hit, i) => (
                  <button key={i} className="reg-hit" onClick={() => go(hit.key, hit.value || undefined)}>
                    <span>{hit.key || "(root)"}</span>
                    {hit.value && <strong>{hit.value}</strong>}
                  </button>
                ))}
              </>
            )}
          </aside>
        )}
      </div>
      {menu && <Layer key={`${menu.x} ${menu.y} ${menu.label}`} menu={menu} onClose={closeMenu} />}
    </>
  );
}
