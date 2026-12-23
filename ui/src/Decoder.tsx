import { useContext, useEffect, useMemo, useRef, useState } from "react";
import { SearchEverywhere } from "./context";
import { decodeText, encodeText, encodeTime, formatTicks, indicators, layers, MAX_CHARS, parseDate, parseKey, readTimes, xor, type Layer, type Reading } from "./decode";
import { formatWall, shownTime, useTime, zoneToUtcMs, type Wall } from "./time";
import "./decoder.css";

type Row = Reading & { extra?: string };
/** Longer values are cut on screen only; Copy still gives all of it. */
const SHOWN = 20_000;
const cut = (value: string, at = SHOWN) => (value.length > at ? `${value.slice(0, at)}…` : value);
const HISTORY = 10;
// Longer input is only unpacked: a box full of it, or every encoding of it, would freeze the page.
const LONG = 200_000;
type Props = {
  active: boolean;
  /** A case is open, so there are tables to search. */
  canSearch: boolean;
  /** A "Decode" click elsewhere. */
  request?: { id: number; text: string };
};

/** Works without a case: everything is computed here, nothing is sent anywhere. */
export function Decoder({ active, canSearch, request }: Props) {
  const box = useRef<HTMLTextAreaElement>(null);
  const [input, setInput] = useState("");
  const [key, setKey] = useState("");
  const [copied, setCopied] = useState("");
  const time = useTime();
  const search = useContext(SearchEverywhere);
  const [history, setHistory] = useState<string[]>([]);
  const [chain, setChain] = useState<{ of: string; steps: Layer[] }>({ of: "", steps: [] });

  /** Set aside what is about to be replaced. */
  const remember = (value: string) => {
    if (value.trim()) setHistory((h) => [value, ...h.filter((v) => v !== value)].slice(0, HISTORY));
  };
  const use = (value: string) => {
    remember(input);
    setInput(value);
    setCopied("");
  };

  useEffect(() => {
    if (active) box.current?.focus();
  }, [active]);
  useEffect(() => {
    if (request) use(request.text);
  }, [request?.id]);

  // Only the end: leading spaces can be part of what is being encoded.
  const text = input.replace(/[\r\n]+$/, "");
  const long = text.length > LONG;
  const short = long ? "" : text;

  const date = parseDate(short, time.settings.format === "mdy" ? "mdy" : "dmy");
  let dateRows: Row[] = [];
  let readAs = "";
  if (date) {
    const zone = date.offset === undefined ? time.zone : "UTC";
    const ms = zoneToUtcMs(date.wall, zone) - (date.offset ?? 0) * 60_000;
    const ticks = BigInt(ms) * 10_000n + BigInt(date.fraction);
    const utc = formatTicks(ticks);
    if (utc) {
      readAs = date.offset === undefined ? `Read as ${time.zone} time.` : "Read with the offset written in the text.";
      const here = shownTime(utc, time.settings);
      dateRows = [
        { name: "UTC", value: shownTime(utc, { zone: "UTC", format: time.settings.format }) },
        ...(time.utc ? [] : [{ name: time.zone, value: here }]),
        ...encodeTime(ticks),
      ];
    }
  }

  const times: Row[] = date ? [] : readTimes(short).map((t) => {
    if (t.local) {
      // No zone is stored, so the clock reading is only rewritten in the chosen date format.
      const [y, mo, d, h, mi, s] = t.utc.split(/[- :.]/).map(Number);
      const fraction = t.utc.includes(".") ? t.utc.slice(t.utc.indexOf(".")) : "";
      return { name: t.name, value: formatWall([y, mo, d, h, mi, s] as Wall, time.settings.format, fraction), extra: "local time, as stored" };
    }
    return { name: t.name, value: shownTime(t.utc, time.settings), extra: time.utc ? "UTC" : `${time.zone} · UTC ${t.utc}` };
  });

  // After a short pause, so a long paste is not unpacked again for every key pressed.
  useEffect(() => {
    let current = true;
    const timer = setTimeout(() => {
      layers(text).then((steps) => current && setChain({ of: text, steps }), () => {});
    }, 150);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [text]);
  // The last finished result stays up until the next one, so nothing jumps while typing.
  const steps = chain.steps;
  const seen = useMemo(() => indicators([chain.of, ...chain.steps.map((s) => s.value)]), [chain]);

  const wanted = parseKey(key);
  const groups: [string, Row[], string?][] = [
    ["This date in every format", dateRows, readAs],
    ["As a timestamp", times, "Only years 1971–2100 are listed."],
    ["XOR", wanted === null || !short ? [] : xor(short, wanted)],
    ["Decoded", date ? [] : decodeText(short)],
    ["Encoded", encodeText(short)],
  ];

  const copy = (id: string, value: string) =>
    navigator.clipboard.writeText(value).then(() => setCopied(id), () => setCopied(""));

  return (
    <section className="page decoder">
      <textarea ref={box} rows={4} spellCheck={false} aria-label="Value to decode" value={cut(input, LONG)} readOnly={input.length > LONG}
        placeholder="Paste a number, hex bytes, Base64, URL, SID, GUID or text to decode it. Type a date (2016-06-21 02:24:12 or 21/06/2016 02:24:12) to get every timestamp encoding."
        onPaste={() => remember(input)} onCut={() => remember(input)} onDrop={() => remember(input)}
        onKeyDown={(e) => {
          const box = e.currentTarget;
          const all = box.selectionStart === 0 && box.selectionEnd === box.value.length;
          if (all && !e.ctrlKey && !e.metaKey && (e.key.length === 1 || e.key === "Backspace" || e.key === "Delete")) remember(input);
        }}
        onChange={(e) => { setInput(e.target.value); setCopied(""); }} />
      <div className="row tools">
        <label className="check">
          XOR key
          <input placeholder="0x5A, 90 or text" title="One byte (90 or 0x5A), several (0x1F2E3D) or a text key" value={key} aria-invalid={key.trim() !== "" && wanted === null}
            onChange={(e) => setKey(e.target.value)} />
        </label>
        {history.length > 0 && (
          <select aria-label="Previous inputs" value="" onChange={(e) => { if (e.target.value) use(history[Number(e.target.value)]); }}>
            <option value="">Previous inputs ({history.length})…</option>
            {history.map((value, i) => <option key={i} value={i}>{cut(value.slice(0, 200).replace(/\s+/g, " "), 70)}</option>)}
          </select>
        )}
        <button disabled={!input} onClick={() => { use(""); box.current?.focus(); }}>Clear</button>
      </div>
      {long && text.length <= MAX_CHARS && <p className="note">{text.length.toLocaleString()} characters: only the start is shown above; all of it is unpacked.</p>}
      {text.length > MAX_CHARS && <p className="note">Too long to unpack layer by layer (over {MAX_CHARS.toLocaleString()} characters).</p>}
      {steps.length > 0 && (
        <div>
          <h2>Unpacked, layer by layer</h2>
          <table>
            <tbody>
              {steps.map((s, i) => (
                <tr key={i}>
                  <th scope="row">{i + 1}. {s.name}</th>
                  <td className="value"><div>{cut(s.value)}</div></td>
                  <td className="act">
                    <button onClick={() => copy(`layer ${i}`, s.value)}>{copied === `layer ${i}` ? "Copied" : "Copy"}</button>
                    <button onClick={() => use(s.value)}>Use as input</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {seen.length > 0 && (
        <div>
          <h2>Indicators in all layers</h2>
          <table>
            <tbody>
              {seen.map((s) => {
                const id = `${s.kind} ${s.value}`;
                return (
                  <tr key={id}>
                    <th scope="row">{s.kind}</th>
                    <td className="value"><div>{s.value}</div></td>
                    <td className="act">
                      <button onClick={() => copy(id, s.value)}>{copied === id ? "Copied" : "Copy"}</button>
                      <button disabled={!canSearch} title={canSearch ? "Search every table of the case" : "Open a case first"}
                        onClick={() => search(s.value)}>Find everywhere</button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {groups.map(([title, rows, note]) => rows.length > 0 && (
        <div key={title}>
          <h2>{title}</h2>
          {note && <p className="note">{note}</p>}
          <table>
            <tbody>
              {rows.map((r) => {
                const id = `${title} ${r.name}`;
                return (
                  <tr key={r.name}>
                    <th scope="row">{r.name}</th>
                    <td className="value">
                      <div>
                        {cut(r.value)}
                        {(r.extra || r.note) && <span className="note">{r.extra ?? r.note}</span>}
                      </div>
                    </td>
                    <td className="act">
                      <button onClick={() => copy(id, r.value)}>{copied === id ? "Copied" : "Copy"}</button>
                      {title === "Decoded" && <button onClick={() => use(r.value)}>Use as input</button>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ))}
    </section>
  );
}
