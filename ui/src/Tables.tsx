import { useEffect, useState } from "react";
import { api, type Filter, type Rule } from "./api";
import { DataView } from "./DataView";
import { label } from "./labels";
import { SideList } from "./SideList";
import { useVt } from "./vt";
import { useTiVersion } from "./ti";

// Slack space, directory indexes and the empty 8.3 short-name twins of long names.
const TIDY: Rule[] = [
  { column: "name", op: "does not end with", value: ".FileSlack" },
  { column: "name", op: "is not", value: "$I30" },
  { any: true, items: [{ column: "name", op: "does not contain", value: "~" }, { column: "size", op: "is not", value: "0" }] },
];

type Props = { fixed?: string; open?: string; initial?: Partial<Filter>; onError: (s: string) => void };

export function Tables({ fixed, open, initial, onError }: Props) {
  const [list, setList] = useState<[string, number][]>([]);
  const [name, setName] = useState(fixed ?? open ?? "");
  const [find, setFind] = useState("");
  // The VirusTotal table appears and grows with its answers.
  const asked = useVt().done;
  const checked = useTiVersion();
  const [tidy, setTidy] = useState(() => localStorage.getItem("tidyFiles") !== "false");

  useEffect(() => {
    if (!fixed) api.tables().then(setList, (e) => onError(String(e)));
  }, [asked, checked]);

  const wanted = find.trim().toLowerCase();
  const visible = list
    .filter(([t]) => `${label(t)} ${t}`.toLowerCase().includes(wanted))
    .sort((a, b) => label(a[0]).localeCompare(label(b[0])));

  return (
    <section className="split">
      {!fixed && (
        <SideList name="Tables">
          <input placeholder="Find a table" aria-label="Find a table" value={find} onChange={(e) => setFind(e.target.value)} />
          {visible.map(([t, n]) => (
            <button key={t} title={t} className={t === name ? "selected" : undefined} onClick={() => setName(t)}>
              <span>{label(t)}</span><span>{n.toLocaleString()}</span>
            </button>
          ))}
        </SideList>
      )}
      {name
        ? <DataView key={name} source={name} initial={name === (fixed ?? open) ? initial : undefined} onError={onError}
            extra={name === "files" && tidy ? TIDY : undefined}
            toolbar={name === "files" && (
              <label className="check" title="Hides .FileSlack entries, $I30 indexes and empty short names containing ~">
                <input type="checkbox" checked={tidy}
                  onChange={(e) => { setTidy(e.target.checked); localStorage.setItem("tidyFiles", String(e.target.checked)); }} />
                Hide slack and duplicate names
              </label>
            )} />
        : <p className="note">Choose a table.</p>}
    </section>
  );
}
