import { useEffect, useRef, useState } from "react";
import { api, validTime, type Filter } from "./api";
import { DataTable, type Column } from "./DataTable";
import { EMPTY, TimeInput } from "./FilterBar";
import { label } from "./labels";
import { useTime } from "./time";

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
  const [hits, setHits] = useState<[string, number][]>();
  const [busy, setBusy] = useState(false);
  const time = useTime();
  // The Files table's own switch (Tables.tsx); it is on unless turned off.
  const tidy = localStorage.getItem("tidyFiles") !== "false";

  useEffect(() => {
    if (active) box.current?.focus();
  }, [active]);

  const latest = useRef(0);
  const run = async (filter: Filter) => {
    const id = ++latest.current;
    setBusy(true);
    setHits(undefined);
    onError("");
    try {
      const found = await api.search(filter);
      if (id !== latest.current) return;
      setHits(found);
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

  const ready = text.trim() !== "" || validTime(from) || validTime(to);

  const columns: Column<[string, number]>[] = [
    {
      id: "where",
      title: "Where",
      // Only drawn with `asked` set.
      cell: ([source]) => <button title={source} onClick={() => onOpen(source, { text: asked!.text, from: asked!.from, to: asked!.to })}>{label(source)}</button>,
    },
    {
      id: "rows",
      title: "Matching rows",
      cell: ([source, count]) => (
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
      </form>
      {!time.utc && <p className="note">From and To are UTC, not {time.zone}.</p>}
      {hits && hits.length === 0 && <p>Nothing matches.</p>}
      {asked && hits && hits.length > 0 && (
        <DataTable name="search-hits" columns={columns} rows={hits} rowKey={([source]) => source} />
      )}
    </section>
  );
}
