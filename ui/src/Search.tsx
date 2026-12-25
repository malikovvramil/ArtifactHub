import { useContext, useEffect, useRef, useState } from "react";
import { api, validTime, type ComputerHits, type Filter } from "./api";
import { Computers } from "./context";
import { DataTable, type Column } from "./DataTable";
import { EMPTY, TimeInput } from "./FilterBar";
import { label } from "./labels";
import { useTime } from "./time";

/** A table with matches; `computer` only when all computers were searched. */
type Hit = { source: string; count: number; computer?: { name: string; folder: string; current: boolean } };

// The search to show again after a hit of another computer was opened.
let kept: Filter | undefined;
export const forgetSearch = () => (kept = undefined);

type Props = {
  active: boolean;
  /** A "Find everywhere" click elsewhere. */
  request?: { id: number; text: string };
  onOpen: (source: string, filter: Partial<Filter>) => void;
  onError: (s: string) => void;
};

export function Search({ active, request, onOpen, onError }: Props) {
  const box = useRef<HTMLInputElement>(null);
  const [text, setText] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [asked, setAsked] = useState<Filter>();
  const [hits, setHits] = useState<Hit[]>();
  const [unread, setUnread] = useState<ComputerHits[]>([]);
  const computers = useContext(Computers);
  const many = computers.list.length > 1;
  const [wantAll, setWantAll] = useState(() => localStorage.getItem("searchAllComputers") !== "false");
  const all = many && wantAll;
  const [busy, setBusy] = useState(false);
  const time = useTime();
  // The Files table's own switch (Tables.tsx); it is on unless turned off.
  const tidy = localStorage.getItem("tidyFiles") !== "false";

  useEffect(() => {
    if (active) box.current?.focus();
  }, [active]);

  const latest = useRef(0);
  const run = async (filter: Filter, everyComputer = all) => {
    const id = ++latest.current;
    setBusy(true);
    setHits(undefined);
    onError("");
    try {
      let found: Hit[];
      let failed: ComputerHits[] = [];
      if (everyComputer) {
        const each = await api.searchComputers(filter);
        found = each.flatMap((c) => c.hits.map(([source, count]) => ({ source, count, computer: c })));
        failed = each.filter((c) => c.error);
      } else {
        found = (await api.search(filter)).map(([source, count]) => ({ source, count }));
      }
      if (id !== latest.current) return;
      setHits(found);
      setUnread(failed);
      setAsked(filter);
    } catch (error) {
      if (id !== latest.current) return;
      onError(String(error));
    }
    setBusy(false);
  };

  useEffect(() => {
    if (!request) return;
    // Words are matched one by one, so a path with spaces still finds itself.
    setText(request.text);
    setFrom("");
    setTo("");
    run({ ...EMPTY, text: request.text });
  }, [request?.id]);

  // Opening a hit of another computer starts its screens afresh; the search comes back with them.
  useEffect(() => {
    if (!kept) return;
    const filter = kept;
    kept = undefined;
    setText(filter.text);
    setFrom(filter.from);
    setTo(filter.to);
    run(filter, true);
  }, []);

  const ready = text.trim() !== "" || validTime(from) || validTime(to);

  // Only drawn with `asked` set. A hit of another computer switches to it first.
  const open = ({ source, computer }: Hit) => {
    const initial = { text: asked!.text, from: asked!.from, to: asked!.to };
    const now = computer && computers.list.find((c) => c.folder === computer.folder);
    if (computer && !(now ? now.current : computer.current)) {
      kept = asked;
      computers.open(computer.folder, { source, initial });
    } else onOpen(source, initial);
  };

  const columns: Column<Hit>[] = [
    ...(hits?.some((h) => h.computer) ? [{ id: "computer", title: "Computer", cell: (h: Hit) => h.computer?.name }] : []),
    {
      id: "where",
      title: "Where",
      cell: (h) => <button title={h.source} onClick={() => open(h)}>{label(h.source)}</button>,
    },
    {
      id: "rows",
      title: "Matching rows",
      cell: ({ source, count }) => (
        <>
          {count.toLocaleString()}
          {source === "files" && tidy && (
            <span className="note" title="Turn off “Hide slack and duplicate names” in the Files table to see them all">
              {" "}incl. slack and duplicate names, hidden when opened
            </span>
          )}
        </>
      ),
    },
  ];

  return (
    <section className="page">
      <form className="row wide" onSubmit={(e) => { e.preventDefault(); if (ready) run({ ...EMPTY, text, from, to }); }}>
        <input ref={box} placeholder="File, program, user, URL, IP… (searches every table)" aria-label="Search everything"
          value={text} onChange={(e) => setText(e.target.value)} />
        <TimeInput label="From" value={from} onChange={setFrom} />
        <TimeInput label="To" value={to} onChange={setTo} />
        <button className="primary" disabled={busy || !ready}>{busy ? "Searching…" : "Search"}</button>
        {many && (
          <label className="check">
            <input type="checkbox" checked={wantAll} onChange={(e) => {
              setWantAll(e.target.checked);
              localStorage.setItem("searchAllComputers", String(e.target.checked));
              if (asked && hits) run(asked, e.target.checked);
            }} />
            All computers
          </label>
        )}
      </form>
      {!time.utc && <p className="note">From and To are UTC, not {time.zone}.</p>}
      {unread.map((c) => <p key={c.folder} className="error" role="alert">Not searched: {c.name}: {c.error}</p>)}
      {hits && hits.length === 0 && <p>Nothing matches.</p>}
      {asked && hits && hits.length > 0 && (
        <DataTable name="search-hits" columns={columns} rows={hits} rowKey={(h) => `${h.computer?.folder ?? ""}/${h.source}`} />
      )}
    </section>
  );
}
